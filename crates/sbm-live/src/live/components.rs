//! Read and verify the allowlisted component files used by install and OTA.

use std::io::ErrorKind;
use std::time::{SystemTime, UNIX_EPOCH};

use sbm_protocol::{
    ARCH_LEDGER_MAX_BYTES, AppearanceConfig, BaseOsRelease, COMMON_LEDGER_MAX_BYTES,
    ComponentLedger, ComponentManifest, ComponentQuarantine, MANIFEST_MAX_BYTES, MAX_LOGO_ASSETS,
    QUARANTINE_MAX_BYTES, TRUST_KEYS_MAX_BYTES, TrustKeySet,
};
use sbm_types::{ComponentArch, ComponentId, KeyScope, SCHEMA_VERSION_V1, is_valid_asset_name};
use sbm_verify::ledger::{DeployMode, accept_active, check_deploy};
use sbm_verify::{
    BaseFloor, Expected, TrustStore, parse_manifest, parse_strict_json, parse_trust_keys,
    verify_manifest, verify_payload,
};

use super::*;

pub(super) const ARCH_LEDGER: &str = "EFI/sbm/components/x86_64/ledger.json";
pub(super) const COMMON_LEDGER: &str = "EFI/sbm/components/common/ledger.json";
pub(super) const BOOT_SIG: &str = "EFI/sbm/components/x86_64/uefi-boot.sig.json";
pub(super) const DEV_KEYS: &str = "EFI/sbm/trust/dev-keys.json";
pub(super) const APPEARANCE: &str = "EFI/sbm/state/appearance.json";
pub(super) const QUARANTINE: &str = "EFI/sbm/components/x86_64/quarantine.json";
pub(super) const RELEASE: &str = "usr/lib/sbm/release";
pub(super) const RELEASE_KEYS: &str = "usr/lib/sbm/trust/release-keys.json";
pub(super) const RELEASE_MAX: usize = 4096;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct CarryoverFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

pub(super) struct ComponentFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

impl ComponentFile {
    fn new(path: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            path: path.into(),
            bytes,
        }
    }

    pub fn stage(self, stage: &Path) -> Result<CarryoverFile> {
        let target = stage.join("carryover").join(&self.path);
        fs::create_dir_all(target.parent().context("Missing carryover parent")?)?;
        sync_write(&target, &self.bytes)?;
        Ok(CarryoverFile {
            path: self.path,
            sha256: digest(&self.bytes),
            size: self.bytes.len() as u64,
        })
    }
}

impl CarryoverFile {
    pub fn read_verified(&self, stage: &Path) -> Result<Vec<u8>> {
        ensure!(
            self.path.starts_with("EFI/sbm/")
                && Path::new(&self.path)
                    .components()
                    .all(|part| { matches!(part, std::path::Component::Normal(_)) }),
            "Invalid component carryover path"
        );
        let bytes = read_bounded(
            &stage.join("carryover").join(&self.path),
            usize::try_from(self.size)?,
        )?
        .context("Staged component carryover file is missing")?;
        ensure!(
            bytes.len() as u64 == self.size && digest(&bytes) == self.sha256,
            "Staged component carryover changed"
        );
        Ok(bytes)
    }
}

pub(super) struct Base {
    pub release: BaseOsRelease,
    keys: TrustKeySet,
}

impl Base {
    pub fn read(root: &Path) -> Result<Self> {
        let metadata = read_bounded(&root.join(RELEASE), RELEASE_MAX)?
            .context("Recovery Linux release metadata is missing")?;
        Self::parse(
            &metadata,
            read_bounded(&root.join(RELEASE_KEYS), TRUST_KEYS_MAX_BYTES)?.as_deref(),
        )
    }

    pub fn parse(metadata: &[u8], keys: Option<&[u8]>) -> Result<Self> {
        Ok(Self {
            release: BaseOsRelease::parse(std::str::from_utf8(metadata)?).map_err(|code| {
                anyhow::anyhow!("Invalid Recovery Linux release metadata: {}", code.as_str())
            })?,
            keys: keys.map_or_else(
                || Ok(TrustKeySet::empty(KeyScope::Release)),
                |bytes| parse_trust_keys(bytes, KeyScope::Release),
            )?,
        })
    }

    fn verify(
        &self,
        manifest: &ComponentManifest,
        id: ComponentId,
        asset: Option<&str>,
        dev: Option<&TrustKeySet>,
    ) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        verify_manifest(
            manifest,
            &Expected::on(id, ComponentArch::X86_64, asset),
            &TrustStore {
                release: &self.keys,
                dev,
                production_trust: self.release.production_trust,
            },
            &BaseFloor::from_release(&self.release),
            i64::try_from(now)?,
        )?;
        Ok(())
    }
}

pub(super) fn read_bounded(path: &Path, cap: usize) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("Open {}", path.display())),
    };
    ensure!(
        file.metadata()?.is_file(),
        "Not a regular file: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= cap,
        "File exceeds its size limit: {}",
        path.display()
    );
    Ok(Some(bytes))
}

fn ledger(esp: &Path, path: &str, cap: usize) -> Result<(ComponentLedger, Option<ComponentFile>)> {
    let Some(bytes) = read_bounded(&esp.join(path), cap)? else {
        return Ok((ComponentLedger::default(), None));
    };
    let ledger: ComponentLedger = parse_strict_json(&bytes, cap)?;
    ensure!(
        ledger.schema_version == SCHEMA_VERSION_V1,
        "Unknown component ledger version"
    );
    Ok((ledger, Some(ComponentFile::new(path, bytes))))
}

fn dev_keys(esp: &Path, base: &Base) -> Result<Option<(TrustKeySet, ComponentFile)>> {
    if base.release.production_trust {
        return Ok(None);
    }
    read_bounded(&esp.join(DEV_KEYS), TRUST_KEYS_MAX_BYTES)?
        .map(|bytes| {
            let keys = parse_trust_keys(&bytes, KeyScope::Dev)?;
            Ok((keys, ComponentFile::new(DEV_KEYS, bytes)))
        })
        .transpose()
}

fn manifest_path(id: ComponentId, asset: Option<&str>) -> String {
    match (id, asset) {
        (ComponentId::UefiLogo, Some(asset)) => {
            format!("EFI/sbm/components/common/logos/{asset}.sig.json")
        }
        (ComponentId::UefiBundle, _) => "EFI/sbm/components/common/uefi-bundle.sig.json".into(),
        _ => format!("EFI/sbm/components/x86_64/{}.sig.json", id.as_str()),
    }
}

fn payload_path(id: ComponentId, asset: Option<&str>, loader: &str) -> String {
    match (id, asset) {
        (ComponentId::UefiBoot, _) => loader.into(),
        (ComponentId::UefiUi, _) => "EFI/sbm/components/x86_64/uefi-ui.efi".into(),
        (ComponentId::UefiBundle, _) => "EFI/sbm/bundle.json".into(),
        (ComponentId::UefiLogo, Some(asset)) => format!("EFI/sbm/cache/logos/{asset}.qoi"),
        _ => format!("EFI/sbm/components/x86_64/{}.bin", id.as_str()),
    }
}

struct Verified {
    manifest: ComponentManifest,
    manifest_bytes: Vec<u8>,
    payload: Vec<u8>,
}

struct Verifier<'a> {
    root: &'a Path,
    base: &'a Base,
    dev: Option<&'a TrustKeySet>,
    ledger: &'a ComponentLedger,
}

impl Verifier<'_> {
    fn active(
        &self,
        id: ComponentId,
        asset: Option<&str>,
        payload: &str,
    ) -> Result<Option<Verified>> {
        let path = manifest_path(id, asset);
        let verify = |bytes: Vec<u8>, pending| -> Result<Verified> {
            let manifest = parse_manifest(&bytes)?;
            self.base.verify(&manifest, id, asset, self.dev)?;
            if pending && accept_active(self.ledger, &manifest).is_err() {
                check_deploy(
                    self.ledger,
                    &manifest,
                    DeployMode::Storage,
                    false,
                    self.base.release.production_trust,
                )?;
            } else {
                accept_active(self.ledger, &manifest)?;
            }
            let payload = read_bounded(
                &self.root.join(payload),
                usize::try_from(manifest.payload_size)?,
            )?
            .context("Active component payload is missing")?;
            verify_payload(&manifest, &payload)?;
            Ok(Verified {
                manifest,
                manifest_bytes: bytes,
                payload,
            })
        };

        if let Some(bytes) =
            read_bounded(&self.root.join(format!("{path}.new")), MANIFEST_MAX_BYTES)?
            && let Ok(verified) = verify(bytes, true)
        {
            return Ok(Some(verified));
        }
        read_bounded(&self.root.join(path), MANIFEST_MAX_BYTES)?
            .map(|bytes| verify(bytes, false))
            .transpose()
    }
}

pub(super) fn verified_loader(esp: &Path, loader: &str) -> Result<(Vec<u8>, KeyScope)> {
    let base = Base::read(Path::new("/"))?;
    let (ledger, _) = ledger(esp, ARCH_LEDGER, ARCH_LEDGER_MAX_BYTES)?;
    let dev = dev_keys(esp, &base)?;
    let verifier = Verifier {
        root: esp,
        base: &base,
        dev: dev.as_ref().map(|(keys, _)| keys),
        ledger: &ledger,
    };
    let active = verifier
        .active(ComponentId::UefiBoot, None, loader)?
        .context("The non-inventory loader is missing a signed manifest")?;
    Ok((active.payload, active.manifest.key_scope))
}

/// Collect active, fully verified components and the state required to boot them.
pub(super) fn collect(
    root: &Path,
    loader: &str,
    profile: Profile,
    include_dev: bool,
    incoming: Option<&Base>,
) -> Result<(Vec<ComponentFile>, Vec<String>)> {
    let source = Base::read(Path::new("/"))?;
    let (arch, arch_file) = ledger(root, ARCH_LEDGER, ARCH_LEDGER_MAX_BYTES)?;
    let (common, common_file) = ledger(root, COMMON_LEDGER, COMMON_LEDGER_MAX_BYTES)?;
    let dev = dev_keys(root, &source)?;
    let dev_allowed = include_dev && incoming.is_none_or(|base| !base.release.production_trust);
    let quarantine = read_bounded(&root.join(QUARANTINE), QUARANTINE_MAX_BYTES)?
        .map(|bytes| {
            let state: ComponentQuarantine = parse_strict_json(&bytes, QUARANTINE_MAX_BYTES)?;
            ensure!(
                state.schema_version == SCHEMA_VERSION_V1,
                "Unknown component quarantine version"
            );
            Ok::<_, anyhow::Error>(ComponentFile::new(QUARANTINE, bytes))
        })
        .transpose()?;
    let appearance = read_bounded(&root.join(APPEARANCE), 4096)?
        .filter(|bytes| {
            parse_strict_json::<AppearanceConfig>(bytes, 4096)
                .is_ok_and(|config| config.schema_version == SCHEMA_VERSION_V1)
        })
        .map(|bytes| ComponentFile::new(APPEARANCE, bytes));
    let mut files: Vec<_> = [arch_file, common_file, quarantine, appearance]
        .into_iter()
        .flatten()
        .collect();

    let mut slots: Vec<_> = ComponentId::ALL
        .into_iter()
        .filter(|&id| id != ComponentId::UefiLogo && (profile == Profile::Full || !id.is_linux()))
        .map(|id| (id, None))
        .collect();
    slots.extend(
        common
            .slots
            .keys()
            .filter_map(|slot| {
                let asset = slot.strip_prefix("uefi-logo/")?;
                is_valid_asset_name(asset).then_some((ComponentId::UefiLogo, Some(asset)))
            })
            .take(MAX_LOGO_ASSETS),
    );

    let mut dev_components = Vec::new();
    let keys = dev.as_ref().map(|(keys, _)| keys);
    for (id, asset) in slots {
        let ledger = if matches!(id, ComponentId::UefiBundle | ComponentId::UefiLogo) {
            &common
        } else {
            &arch
        };
        let verifier = Verifier {
            root,
            base: &source,
            dev: keys,
            ledger,
        };
        let payload = payload_path(id, asset, loader);
        let active = match verifier.active(id, asset, &payload) {
            Ok(Some(active)) => active,
            Ok(None) => continue,
            Err(err) => {
                eprintln!("Skipping unusable component {}: {err:#}", id.as_str());
                continue;
            }
        };
        if active.manifest.key_scope == KeyScope::Dev {
            if !dev_allowed {
                continue;
            }
            dev_components.push(active.manifest.slot_key());
        }
        if incoming.is_some_and(|base| base.verify(&active.manifest, id, asset, keys).is_err()) {
            dev_components.retain(|component| component != &active.manifest.slot_key());
            continue;
        }
        files.push(ComponentFile::new(
            manifest_path(id, asset),
            active.manifest_bytes,
        ));
        if id != ComponentId::UefiBoot || incoming.is_some() {
            files.push(ComponentFile::new(
                payload_path(id, asset, MENU),
                active.payload,
            ));
        }
    }
    if let Some((_, keys)) = dev
        && dev_allowed
        && (incoming.is_some() || !dev_components.is_empty())
    {
        files.insert(0, keys);
    }
    Ok((files, dev_components))
}
