//! Ingestion and validation of one native SBM Core disk image (the mkosi
//! `Format=disk` output) and of one SBM UEFI menu binary.

use std::io::Read;
use std::path::{Path, PathBuf};

use sbm_types::CpuArch;
use serde::{Deserialize, Serialize};

use crate::erofs::{self, ErofsInfo};
use crate::error::{MediaError, Result};
use crate::esp;
use crate::gpt::{self, Gpt, GptPartition, types};
use crate::io::{read_vec_at, sha256_file, sha256_hex};
use crate::lock::{self, LockedInput, arch_name};
use crate::metadata::PackageProvenance;
use crate::pe::{self, PeInfo, SbatInfo, UkiInfo};
use crate::safety::{RegularInput, open_regular_input};
use crate::verity::{self, VerityReport};

/// UKIs larger than this are refused (the menu hashes up to 2 GiB).
pub const UKI_LIMIT: u64 = 1024 * 1024 * 1024;
/// Menu binaries larger than this are refused.
pub const MENU_LIMIT: u64 = 64 * 1024 * 1024;
/// Companion package manifest / license TSV size limit.
pub const PROVENANCE_LIMIT: u64 = 32 * 1024 * 1024;

pub fn root_type(arch: CpuArch) -> gpt::Guid {
    match arch {
        CpuArch::Aarch64 => types::root_arm64(),
        _ => types::root_x86_64(),
    }
}

pub fn verity_type(arch: CpuArch) -> gpt::Guid {
    match arch {
        CpuArch::Aarch64 => types::root_arm64_verity(),
        _ => types::root_x86_64_verity(),
    }
}

pub fn fallback_name(arch: CpuArch) -> &'static str {
    match arch {
        CpuArch::Aarch64 => "BOOTAA64.EFI",
        _ => "BOOTX64.EFI",
    }
}

/// `EFI/sbm/recovery/slot-a/sbm-core-<arch>.efi` relative to the ESP root.
pub fn slot_uki_path(slot: &str, arch: CpuArch) -> String {
    format!("EFI/sbm/recovery/{slot}/sbm-core-{}.efi", arch_name(arch))
}

/// Firmware-style path with backslashes, as recorded in manifests.
pub fn efi_path(path: &str) -> String {
    format!("\\{}", path.replace('/', "\\"))
}

fn check_digest(what: &str, expected: &str, actual: &str) -> Result<()> {
    if expected != actual {
        return Err(MediaError::Digest {
            what: what.into(),
            expected: expected.into(),
            actual: actual.into(),
        });
    }
    Ok(())
}

#[derive(Debug)]
pub struct MenuInput {
    pub arch: CpuArch,
    pub path: PathBuf,
    pub identity: crate::safety::FileIdentity,
    pub locked: LockedInput,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub pe: PeInfo,
    pub sbat: Option<SbatInfo>,
}

pub fn load_menu(path: &Path, locked: &LockedInput, arch: CpuArch) -> Result<MenuInput> {
    let what = format!("menu.{}", arch_name(arch));
    let input = open_regular_input(path)?;
    if input.size > MENU_LIMIT {
        return Err(MediaError::input(&what, "larger than 64 MiB"));
    }
    let bytes =
        read_vec_at(&input.file, 0, input.size as usize).map_err(|e| MediaError::io(path, e))?;
    let sha256 = sha256_hex(&bytes);
    check_digest(&what, &locked.sha256, &sha256)?;
    let info = pe::require_efi_app(&bytes, arch, &what)?;
    let sbat = info.parse_sbat(&bytes, &what)?;
    if !locked.fixture && sbat.is_none() {
        return Err(MediaError::input(
            &what,
            "release menu binaries must carry .sbat",
        ));
    }
    if info.has_section(".linux") {
        return Err(MediaError::input(&what, "menu binary looks like a UKI"));
    }
    Ok(MenuInput {
        arch,
        path: path.to_path_buf(),
        identity: input.identity.clone(),
        locked: locked.clone(),
        bytes,
        sha256,
        pe: info,
        sbat,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreSummary {
    pub arch: String,
    pub image_sha256: String,
    pub image_bytes: u64,
    pub uki_source: String,
    pub uki_sha256: String,
    pub uki_bytes: u64,
    pub roothash: String,
    pub cmdline: String,
    pub os_release: Vec<(String, String)>,
    pub root: GptPartition,
    pub verity: GptPartition,
    pub root_sha256: String,
    pub verity_sha256: String,
    pub verity_superblock: verity::Superblock,
    pub erofs: ErofsInfo,
}

#[derive(Debug)]
pub struct CoreInput {
    pub arch: CpuArch,
    pub path: PathBuf,
    pub locked: LockedInput,
    pub image: RegularInput,
    pub gpt: Gpt,
    pub root: GptPartition,
    pub verity: GptPartition,
    pub uki: Vec<u8>,
    pub uki_info: UkiInfo,
    pub verity_report: VerityReport,
    pub summary: CoreSummary,
}

fn single<'a>(parts: Vec<&'a GptPartition>, what: &str, kind: &str) -> Result<&'a GptPartition> {
    match parts.as_slice() {
        [one] => Ok(one),
        [] => Err(MediaError::input(what, format!("no {kind} partition"))),
        _ => Err(MediaError::input(
            what,
            format!("more than one {kind} partition"),
        )),
    }
}

/// Validate a native Core disk image end to end.
pub fn load_core(path: &Path, locked: &LockedInput, arch: CpuArch) -> Result<CoreInput> {
    let what = format!("core.{}", arch_name(arch));
    let image = open_regular_input(path)?;
    let sha256 = sha256_file(&image.file).map_err(|e| MediaError::io(path, e))?;
    check_digest(&what, &locked.sha256, &sha256)?;
    let table = gpt::read_gpt_strict(&image.file, image.size, &what)?;

    let other = match arch {
        CpuArch::Aarch64 => CpuArch::X86_64,
        _ => CpuArch::Aarch64,
    };
    let esp_part = single(table.by_type(types::esp()), &what, "EFI System")?;
    let root = single(table.by_type(root_type(arch)), &what, "native root")?.clone();
    let verity_part = single(
        table.by_type(verity_type(arch)),
        &what,
        "native root verity",
    )?
    .clone();
    for p in &table.partitions {
        let known = p.type_guid == types::esp()
            || p.type_guid == root_type(arch)
            || p.type_guid == verity_type(arch);
        if !known {
            let label = if p.type_guid == root_type(other) || p.type_guid == verity_type(other) {
                "foreign-architecture root"
            } else {
                p.type_name()
            };
            return Err(MediaError::input(
                &what,
                format!(
                    "unexpected {label} partition {} ({})",
                    p.number, p.type_guid
                ),
            ));
        }
    }

    // The UKI, from the slot path the Core build writes or the fallback.
    let slot_path = slot_uki_path("slot-a", arch);
    let fallback_path = format!("EFI/BOOT/{}", fallback_name(arch));
    let esp_offset = esp_part.offset();
    let esp_len = esp_part.size();
    let from_slot = esp::read_file(
        &image.file,
        esp_offset,
        esp_len,
        &slot_path,
        UKI_LIMIT,
        &what,
    )?;
    let from_fallback = esp::read_file(
        &image.file,
        esp_offset,
        esp_len,
        &fallback_path,
        UKI_LIMIT,
        &what,
    )?;
    let (uki, uki_source) = match (from_slot, from_fallback) {
        (Some(a), Some(b)) if a != b => {
            return Err(MediaError::input(
                &what,
                format!("{slot_path} and {fallback_path} differ; refusing to guess"),
            ));
        }
        (Some(a), _) => (a, slot_path),
        (None, Some(b)) => (b, fallback_path),
        (None, None) => {
            return Err(MediaError::input(
                &what,
                format!("no UKI at {slot_path} or {fallback_path}"),
            ));
        }
    };
    let uki_info = pe::inspect_uki(&uki, arch, &format!("{what} UKI"))?;
    if !locked.fixture && !uki_info.has_sbat {
        return Err(MediaError::input(&what, "release UKI must carry .sbat"));
    }

    let (data_uuid, hash_uuid) = verity::partuuids_from_roothash(&uki_info.roothash)
        .ok_or_else(|| MediaError::input(&what, "unparseable roothash"))?;
    if root.unique_guid != data_uuid {
        return Err(MediaError::input(
            &what,
            format!(
                "root PARTUUID {} is not the first half of roothash ({data_uuid})",
                root.unique_guid
            ),
        ));
    }
    if verity_part.unique_guid != hash_uuid {
        return Err(MediaError::input(
            &what,
            format!(
                "verity PARTUUID {} is not the second half of roothash ({hash_uuid})",
                verity_part.unique_guid
            ),
        ));
    }
    let report = verity::verify(
        &image.file,
        root.offset(),
        root.size(),
        &image.file,
        verity_part.offset(),
        verity_part.size(),
        &what,
    )?;
    if report.root_hash != uki_info.roothash {
        return Err(MediaError::input(
            &what,
            format!(
                "recomputed root hash {} differs from the UKI roothash {}",
                report.root_hash, uki_info.roothash
            ),
        ));
    }
    let erofs_info = erofs::inspect(&image.file, root.offset(), report.data_bytes, &what)?;

    let root_sha256 = crate::io::sha256_range(&image.file, root.offset(), root.size())
        .map_err(|e| MediaError::io(path, e))?;
    let verity_sha256 =
        crate::io::sha256_range(&image.file, verity_part.offset(), verity_part.size())
            .map_err(|e| MediaError::io(path, e))?;
    let summary = CoreSummary {
        arch: arch_name(arch).into(),
        image_sha256: sha256,
        image_bytes: image.size,
        uki_source: uki_source.clone(),
        uki_sha256: sha256_hex(&uki),
        uki_bytes: uki.len() as u64,
        roothash: uki_info.roothash.clone(),
        cmdline: uki_info.cmdline.clone(),
        os_release: uki_info.os_release.clone(),
        root: root.clone(),
        verity: verity_part.clone(),
        root_sha256,
        verity_sha256,
        verity_superblock: report.superblock.clone(),
        erofs: erofs_info,
    };
    Ok(CoreInput {
        arch,
        path: path.to_path_buf(),
        locked: locked.clone(),
        image,
        gpt: table,
        root,
        verity: verity_part,
        uki,
        uki_info,
        verity_report: report,
        summary,
    })
}

#[derive(Debug, Deserialize)]
struct MkosiManifestConfig {
    #[serde(default)]
    distribution: Option<String>,
    #[serde(default)]
    release: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MkosiManifest {
    #[serde(default)]
    config: Option<MkosiManifestConfig>,
    #[serde(default)]
    packages: Vec<serde_json::Value>,
}

/// Verify and summarise optional package provenance files pinned on a
/// [`LockedInput`] (mkosi JSON manifest and/or package-licenses TSV).
pub fn load_package_provenance(
    lock_path: &Path,
    locked: &LockedInput,
    what: &str,
) -> Result<Option<PackageProvenance>> {
    if locked.package_manifest.is_none() && locked.package_licenses.is_none() {
        return Ok(None);
    }
    let mut prov = PackageProvenance {
        manifest_filename: None,
        manifest_sha256: None,
        distribution: None,
        release: None,
        package_count: None,
        licenses_filename: None,
        licenses_sha256: None,
        license_entry_count: None,
    };
    if let (Some(rel), Some(expected_sha)) = (
        locked.package_manifest.as_deref(),
        locked.package_manifest_sha256.as_deref(),
    ) {
        let full = lock::resolve_relative(lock_path, rel);
        let input = open_regular_input(&full)?;
        if input.size > PROVENANCE_LIMIT {
            return Err(MediaError::input(
                what,
                "package_manifest exceeds 32 MiB size limit",
            ));
        }
        let mut bytes = Vec::with_capacity(input.size as usize);
        (&input.file)
            .read_to_end(&mut bytes)
            .map_err(|e| MediaError::io(&full, e))?;
        let actual_sha = sha256_hex(&bytes);
        check_digest(
            &format!("{what}.package_manifest"),
            expected_sha,
            &actual_sha,
        )?;
        let parsed: MkosiManifest = serde_json::from_slice(&bytes).map_err(|e| {
            MediaError::input(
                format!("{what}.package_manifest"),
                format!("not valid mkosi manifest JSON: {e}"),
            )
        })?;
        prov.manifest_filename = full.file_name().map(|n| n.to_string_lossy().to_string());
        prov.manifest_sha256 = Some(actual_sha);
        if let Some(cfg) = parsed.config {
            prov.distribution = cfg.distribution;
            prov.release = cfg.release;
        }
        prov.package_count = Some(parsed.packages.len());
    }
    if let (Some(rel), Some(expected_sha)) = (
        locked.package_licenses.as_deref(),
        locked.package_licenses_sha256.as_deref(),
    ) {
        let full = lock::resolve_relative(lock_path, rel);
        let input = open_regular_input(&full)?;
        if input.size > PROVENANCE_LIMIT {
            return Err(MediaError::input(
                what,
                "package_licenses exceeds 32 MiB size limit",
            ));
        }
        let mut text = String::new();
        (&input.file)
            .read_to_string(&mut text)
            .map_err(|e| MediaError::io(&full, e))?;
        let actual_sha = sha256_hex(text.as_bytes());
        check_digest(
            &format!("{what}.package_licenses"),
            expected_sha,
            &actual_sha,
        )?;
        let entries = text.lines().filter(|l| !l.trim().is_empty()).count();
        prov.licenses_filename = full.file_name().map(|n| n.to_string_lossy().to_string());
        prov.licenses_sha256 = Some(actual_sha);
        prov.license_entry_count = Some(entries);
    }
    Ok(Some(prov))
}
