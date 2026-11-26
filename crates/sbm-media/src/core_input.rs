//! Ingestion and validation of one native SBM Core disk image (the mkosi
//! `Format=disk` output) and of one SBM UEFI menu binary.

use std::path::{Path, PathBuf};

use sbm_types::CpuArch;
use serde::Serialize;

use crate::erofs::{self, ErofsInfo};
use crate::error::{MediaError, Result};
use crate::esp;
use crate::gpt::{self, Gpt, GptPartition, types};
use crate::io::{read_vec_at, sha256_file, sha256_hex};
use crate::lock::{LockedInput, arch_name};
use crate::pe::{self, PeInfo, UkiInfo};
use crate::safety::{RegularInput, open_regular_input};
use crate::verity::{self, VerityReport};

/// UKIs larger than this are refused (the menu hashes up to 2 GiB).
pub const UKI_LIMIT: u64 = 1024 * 1024 * 1024;
/// Menu binaries larger than this are refused.
pub const MENU_LIMIT: u64 = 64 * 1024 * 1024;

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
    if !locked.fixture && !info.has_section(".sbat") {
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
