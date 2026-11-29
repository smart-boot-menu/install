use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Args, Subcommand};
use sbm_manager_cli::remote::{self, LanApiResponse};
use sbm_protocol::{
    ComponentManifest, ComponentsReport, DeployMode, MANIFEST_MAX_BYTES, PROTOCOL_V1,
    PromoteRequest, ResetRequest, ResetScope, RollbackRequest, RollbackTarget, SBMC_CONTENT_TYPE,
    SBMC_HEADER_LEN, encode_sbmc, entry_key, manifest_fields_well_formed, slot_key, split_sbmc,
};
use sbm_types::{ComponentArch, ComponentId, KeyScope, SCHEMA_VERSION_V1, is_valid_build_id};
use sbm_verify::sign::{
    DevSigningKeyFile, SIGNING_KEY_FILE_MAX_BYTES, sign_component, trust_key_set,
};
use sbm_verify::{parse_manifest, sha256_hex, validate_payload, verify_payload};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub(crate) struct ComponentCli {
    #[arg(long, global = true)]
    host: Option<String>,
    #[arg(long, global = true)]
    port: Option<u16>,
    #[arg(long, global = true)]
    token: Option<String>,
    #[command(subcommand)]
    command: ComponentCommand,
}

#[derive(Debug, Subcommand)]
enum ComponentCommand {
    /// Generate a local Ed25519 development signing key.
    Keygen {
        #[arg(long, default_value = "default")]
        name: String,
    },
    /// Export the public key for enrollment on a development stick.
    TrustExport {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Validate and sign a payload into an SBMC artifact.
    Sign {
        #[arg(value_parser = parse_component)]
        component: ComponentId,
        file: PathBuf,
        #[arg(long, value_parser = parse_arch)]
        arch: ComponentArch,
        #[command(flatten)]
        signing: SigningOptions,
        #[arg(long)]
        out: PathBuf,
    },
    /// Upload an SBMC artifact, or sign a payload and upload it.
    Deploy {
        #[arg(value_parser = parse_component)]
        component: ComponentId,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long, value_parser = parse_mode)]
        to: DeployMode,
        #[arg(long)]
        sign: bool,
        #[command(flatten)]
        signing: SigningOptions,
        #[command(flatten)]
        boot: BootOptions,
        #[arg(long)]
        allow_downgrade: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        force_direct: bool,
        #[arg(long)]
        no_apply_live: bool,
    },
    /// Commit the active Linux RAM component or confirmed UEFI trial to storage.
    Promote {
        #[arg(value_parser = parse_component)]
        component: ComponentId,
        #[arg(long)]
        allow_downgrade: bool,
        #[command(flatten)]
        boot: BootOptions,
    },
    /// Restore the previous verified component or the base component.
    Rollback {
        #[arg(value_parser = parse_component)]
        component: ComponentId,
        #[arg(long)]
        asset_name: Option<String>,
        #[arg(long, value_parser = parse_rollback)]
        to: RollbackTarget,
        #[command(flatten)]
        boot: BootOptions,
    },
    /// Reset component overrides in the selected scope.
    Reset {
        #[arg(long, value_parser = parse_scope)]
        scope: ResetScope,
        #[command(flatten)]
        boot: BootOptions,
    },
    /// Report current overrides, trust mode, and accepted sequence watermarks.
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct SigningOptions {
    #[arg(long, default_value = "default")]
    key: String,
    #[arg(long)]
    asset_name: Option<String>,
    #[arg(long, default_value = env!("SBM_VERSION"))]
    version: String,
    #[arg(long)]
    sequence: Option<u64>,
    #[arg(long, default_value_t = 1)]
    security_epoch: u32,
}

#[derive(Debug, Args)]
struct BootOptions {
    #[arg(long)]
    bitlocker_key_ready: bool,
    #[arg(long)]
    reboot: bool,
}

fn parse_component(value: &str) -> Result<ComponentId, String> {
    ComponentId::parse(value).ok_or_else(|| format!("Unknown component {value}"))
}

fn parse_arch(value: &str) -> Result<ComponentArch, String> {
    ComponentArch::parse(value).ok_or_else(|| format!("Unknown component architecture {value}"))
}

fn parse_mode(value: &str) -> Result<DeployMode, String> {
    DeployMode::parse(value).ok_or_else(|| "Expected ram, storage, or trial".to_owned())
}

fn parse_scope(value: &str) -> Result<ResetScope, String> {
    ResetScope::parse(value).ok_or_else(|| "Expected ram, trial, storage, or all".to_owned())
}

fn parse_rollback(value: &str) -> Result<RollbackTarget, String> {
    match value {
        "prev" => Ok(RollbackTarget::Prev),
        "base" => Ok(RollbackTarget::Base),
        _ => Err("Expected prev or base".to_owned()),
    }
}

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

struct Target {
    host: String,
    port: u16,
    token: String,
}

impl Target {
    fn request(
        &self,
        action: Option<&str>,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<LanApiResponse> {
        remote::component_request(
            &self.host,
            self.port,
            &self.token,
            action,
            content_type,
            bytes,
        )
    }

    fn status(&self) -> Result<ComponentsReport> {
        let response = self.request(None, "application/json", &[])?;
        Ok(serde_json::from_value(response.body)?)
    }

    fn post(&self, action: &str, body: &impl Serialize) -> Result<()> {
        print_json(
            &self
                .request(Some(action), "application/json", &serde_json::to_vec(body)?)?
                .body,
        )
    }
}

impl ComponentCli {
    pub(crate) fn run(self) -> Result<()> {
        let target = || {
            if self.token.is_none()
                && let Some(host) = &self.host
            {
                let paired = remote::load_paired_sticks()?;
                ensure!(
                    paired
                        .iter()
                        .any(|stick| &stick.mdns_host == host || &stick.hostname == host),
                    "Provide --token when targeting an unpaired address"
                );
            }
            let (host, port, token, _) = remote::resolve_target_stick(
                self.host.as_deref(),
                self.port,
                self.token.as_deref(),
            )?;
            ensure!(
                !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()),
                "A valid LAN bearer token is required"
            );
            Ok::<_, anyhow::Error>(Target { host, port, token })
        };
        match self.command {
            ComponentCommand::Keygen { name } => {
                let path = key_path(&name)?;
                let key = DevSigningKeyFile::generate(&name, now()?)?;
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                save_new(&path, &key.to_json()?)?;
                println!("{} {}", key.key_id, path.display());
            }
            ComponentCommand::TrustExport { name, out } => {
                let key = load_key(&name)?;
                let trust =
                    trust_key_set(KeyScope::Dev, vec![key.trust_key(&ComponentId::ALL, None)]);
                if let Some(path) = out {
                    save_new(&path, &serde_json::to_vec_pretty(&trust)?)?;
                } else {
                    print_json(&trust)?;
                }
            }
            ComponentCommand::Sign {
                component,
                file,
                arch,
                signing,
                out,
            } => {
                let bytes = read_limited(&file, component.max_bytes())?;
                let frame = sign_frame(component, arch, &bytes, &signing, 1, 0)?;
                save_new(&out, &frame)?;
                println!("{}", out.display());
            }
            ComponentCommand::Deploy {
                component,
                artifact,
                to,
                sign,
                signing,
                boot,
                allow_downgrade,
                force,
                force_direct,
                no_apply_live,
            } => {
                ensure!(
                    to.allows(component),
                    "{} does not support {}",
                    component.as_str(),
                    to.as_str()
                );
                ensure!(
                    to != DeployMode::Trial || !allow_downgrade,
                    "Trial cannot allow downgrades"
                );
                let target = target()?;
                let frame = if sign {
                    let payload = read_limited(&artifact, component.max_bytes())?;
                    let arch = detect_arch(component, &payload)?;
                    let report = target.status()?;
                    ensure!(!report.production_trust, "The target uses production trust");
                    let slot = slot_key(component, signing.asset_name.as_deref());
                    let floor = report
                        .highest_sequences
                        .get(&entry_key(&slot, KeyScope::Dev))
                        .copied()
                        .unwrap_or_default();
                    sign_frame(component, arch, &payload, &signing, report.base_abi, floor)?
                } else {
                    let bytes = read_limited(
                        &artifact,
                        component.max_bytes() + (SBMC_HEADER_LEN + MANIFEST_MAX_BYTES) as u64,
                    )?;
                    let (manifest, payload) =
                        split_sbmc(&bytes).map_err(|e| anyhow!(e.as_str()))?;
                    let manifest = parse_manifest(manifest)?;
                    ensure!(
                        manifest.component == component,
                        "Artifact is for a different component"
                    );
                    if let Some(name) = signing.asset_name {
                        ensure!(
                            manifest.asset_name.as_deref() == Some(&name),
                            "Artifact has a different asset name"
                        );
                    }
                    verify_payload(&manifest, payload)?;
                    bytes
                };
                let action = format!(
                    "deploy?mode={}&apply_live={}&reboot={}&bitlocker_ack={}&allow_downgrade={allow_downgrade}&force={force}&force_direct={force_direct}",
                    to.as_str(),
                    !no_apply_live,
                    boot.reboot,
                    boot.bitlocker_key_ready,
                );
                print_json(
                    &target
                        .request(Some(&action), SBMC_CONTENT_TYPE, &frame)?
                        .body,
                )?;
            }
            ComponentCommand::Promote {
                component,
                allow_downgrade,
                boot,
            } => {
                target()?.post(
                    "promote",
                    &PromoteRequest {
                        component,
                        allow_downgrade,
                        bitlocker_ack: boot.bitlocker_key_ready,
                        reboot: boot.reboot,
                    },
                )?;
            }
            ComponentCommand::Rollback {
                component,
                asset_name,
                to,
                boot,
            } => {
                target()?.post(
                    "rollback",
                    &RollbackRequest {
                        component,
                        asset_name,
                        to,
                        bitlocker_ack: boot.bitlocker_key_ready,
                        reboot: boot.reboot,
                    },
                )?;
            }
            ComponentCommand::Reset { scope, boot } => {
                target()?.post(
                    "reset",
                    &ResetRequest {
                        scope,
                        bitlocker_ack: boot.bitlocker_key_ready,
                        reboot: boot.reboot,
                    },
                )?;
            }
            ComponentCommand::Status { json } => {
                let report = target()?.status()?;
                if json {
                    print_json(&report)?;
                } else {
                    println!(
                        "Base ABI {} · {} trust · {} dev keys",
                        report.base_abi,
                        if report.production_trust {
                            "production"
                        } else {
                            "development"
                        },
                        report.dev_keys_enrolled
                    );
                    for status in report.components {
                        println!(
                            "{:13} {:?} {}",
                            status.component.as_str(),
                            status.source,
                            status.build_id.as_deref().unwrap_or("base")
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

fn key_path(name: &str) -> Result<PathBuf> {
    ensure!(
        is_valid_build_id(name),
        "Use 1–64 ASCII letters, digits, dots, underscores, or hyphens for the key name"
    );
    if let Some(path) = std::env::var_os("SBM_SIGNING_KEY").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let home = || {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("HOME is unset")
    };
    let base = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support/SBM-Manager")
    } else {
        match std::env::var_os("XDG_CONFIG_HOME").filter(|p| !p.is_empty()) {
            Some(path) => PathBuf::from(path).join("sbm-manager"),
            None => home()?.join(".config/sbm-manager"),
        }
    };
    Ok(base
        .join("signing-keys")
        .join(format!("{name}.ed25519.json")))
}

fn load_key(name: &str) -> Result<DevSigningKeyFile> {
    let path = key_path(name)?;
    let file = File::open(&path).with_context(|| format!("Open {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
        "Signing key must be a private file (mode 0600)"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(SIGNING_KEY_FILE_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(DevSigningKeyFile::parse(&bytes)?)
}

fn read_limited(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = File::open(path).with_context(|| format!("Open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "Artifact must be a regular file"
    );
    file.take(cap + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= cap,
        "Artifact exceeds the component size limit"
    );
    Ok(bytes)
}

fn save_new(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("Save {}", path.display()))?;
    Ok(())
}

fn detect_arch(component: ComponentId, payload: &[u8]) -> Result<ComponentArch> {
    [
        ComponentArch::Any,
        ComponentArch::X86_64,
        ComponentArch::Aarch64,
    ]
    .into_iter()
    .find(|&arch| {
        component.allows_arch(arch)
            && validate_payload(component.expected_format(), arch, payload).is_ok()
    })
    .context("Payload is invalid for the component or architecture")
}

fn sign_frame(
    component: ComponentId,
    arch: ComponentArch,
    payload: &[u8],
    options: &SigningOptions,
    base_abi: u32,
    floor: u64,
) -> Result<Vec<u8>> {
    validate_payload(component.expected_format(), arch, payload)?;
    ensure!(
        component.allows_arch(arch),
        "Architecture is invalid for this component"
    );
    let issued_at_unix = now()?;
    let sequence = match options.sequence {
        Some(sequence) => sequence,
        None => (issued_at_unix as u64).max(floor.checked_add(1).context("Sequence exhausted")?),
    };
    let key = load_key(&options.key)?;
    let build_id = format!(
        "{}-{sequence}-{}",
        component.as_str(),
        &sha256_hex(payload)[..16]
    );
    let mut manifest = ComponentManifest {
        schema_version: SCHEMA_VERSION_V1.into(),
        component,
        arch,
        version: options.version.clone(),
        build_id,
        security_epoch: options.security_epoch,
        sequence,
        payload_format: component.expected_format(),
        payload_size: 0,
        payload_sha256: String::new(),
        min_base_abi: base_abi,
        max_base_abi: None,
        ipc_protocol_min: PROTOCOL_V1,
        ipc_protocol_max: PROTOCOL_V1,
        asset_name: options.asset_name.clone(),
        key_scope: KeyScope::Dev,
        key_id: key.key_id.clone(),
        issued_at_unix,
        expires_at_unix: None,
        signature_ed25519_hex: String::new(),
    };
    sign_component(&mut manifest, payload, &key.signing_key()?)?;
    ensure!(
        manifest_fields_well_formed(&manifest),
        "Invalid manifest fields, version, or asset name"
    );
    encode_sbmc(&serde_json::to_vec(&manifest)?, payload).map_err(|e| anyhow!(e.as_str()))
}

fn print_json(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
