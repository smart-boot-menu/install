//! End-to-end verification of an assembled medium.
//!
//! Used twice: on the staged bytes before a build is published, and by
//! `sbm-install media verify` on any copy a tester downloads. Supports both
//! primary architecture-specific media (3 GPT partitions: ESP + native
//! root/verity) and optional experimental dual-architecture media (5 GPT
//! partitions), recomputes dm-verity trees, enforces architecture isolation
//! on the ESP, and cross-checks every metadata document against the bytes
//! it describes.

use std::collections::BTreeSet;
use std::path::Path;

use sbm_protocol::{BootPolicy, RecoveryManifest};
use sbm_types::CpuArch;
use serde::Serialize;

use crate::core_input::{efi_path, root_type, slot_uki_path, verity_type};
use crate::erofs;
use crate::error::{MediaError, Result};
use crate::esp::{self, EspReport};
use crate::gpt::{self, Gpt, MbrKind, types};
use crate::io::{MIB, sha256_hex};
use crate::lock::{ARCHES, arch_name};
use crate::metadata::{MEDIA_SCHEMA, MediaDescription, paths};
use crate::pe;
use crate::profile::MediaTarget;
use crate::safety::open_regular_input;
use crate::verity;

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Require the medium to be (or not be) a fixture candidate.
    pub expect_fixture: Option<bool>,
    /// Require a specific target architecture set (`x86_64`, `aarch64`, or `dualarch`).
    pub expect_target: Option<MediaTarget>,
    /// Allow a lab-only one-shot policy.
    pub expect_lab: bool,
    /// Skip the dm-verity recomputation (structure-only quick check).
    pub skip_verity: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchReport {
    pub arch: String,
    pub menu_sha256: String,
    pub menu_bytes: u64,
    pub uki_sha256: String,
    pub uki_bytes: u64,
    pub roothash: String,
    pub root_partuuid: String,
    pub verity_partuuid: String,
    pub verity_recomputed: bool,
    pub erofs_bytes: u64,
    pub os_release: Vec<(String, String)>,
    pub cmdline: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub image_bytes: u64,
    pub candidate: String,
    pub profile: String,
    pub target: String,
    pub experimental: bool,
    pub fixture: bool,
    pub gpt: Gpt,
    pub esp: EspReport,
    pub arches: Vec<ArchReport>,
    pub checks: Vec<String>,
}

fn fail(reason: impl Into<String>) -> MediaError {
    MediaError::Verify(reason.into())
}

fn read_esp_file(
    image: &std::fs::File,
    esp: &gpt::GptPartition,
    path: &str,
    limit: u64,
) -> Result<Vec<u8>> {
    esp::read_file(image, esp.offset(), esp.size(), path, limit, "ESP")?
        .ok_or_else(|| fail(format!("ESP is missing {path}")))
}

/// Detect the target architecture set strictly from the GPT partition sequence.
fn detect_target_from_gpt(table: &Gpt) -> Result<MediaTarget> {
    let actual: Vec<gpt::Guid> = table.partitions.iter().map(|p| p.type_guid).collect();
    let x86 = [
        types::esp(),
        root_type(CpuArch::X86_64),
        verity_type(CpuArch::X86_64),
    ];
    let arm = [
        types::esp(),
        root_type(CpuArch::Aarch64),
        verity_type(CpuArch::Aarch64),
    ];
    let dual = [
        types::esp(),
        root_type(CpuArch::X86_64),
        verity_type(CpuArch::X86_64),
        root_type(CpuArch::Aarch64),
        verity_type(CpuArch::Aarch64),
    ];
    let detected = if actual == x86 {
        MediaTarget::X86_64
    } else if actual == arm {
        MediaTarget::Aarch64
    } else if actual == dual {
        MediaTarget::DualArch
    } else {
        let desc: Vec<String> = table
            .partitions
            .iter()
            .map(|p| format!("#{} {}", p.number, p.type_name()))
            .collect();
        return Err(fail(format!(
            "unexpected GPT partition layout ({} partitions: {}); expected 3 partitions (ESP + native root/verity) or 5 partitions (experimental dualarch)",
            table.partitions.len(),
            desc.join(", ")
        )));
    };
    for (i, p) in table.partitions.iter().enumerate() {
        if p.number != i as u32 + 1 {
            return Err(fail(format!(
                "partition slot {} has unexpected number {}",
                i + 1,
                p.number
            )));
        }
        if p.first_lba % 2048 != 0 {
            return Err(fail(format!("partition {} is not 1 MiB aligned", p.number)));
        }
    }
    Ok(detected)
}

pub fn verify_image(path: &Path, opts: &VerifyOptions) -> Result<VerifyReport> {
    let input = open_regular_input(path)?;
    let image = &input.file;
    let mut checks = Vec::new();

    let table = gpt::read_gpt_strict(image, input.size, "image")?;
    if table.mbr != MbrKind::Protective {
        return Err(fail("protective MBR missing"));
    }
    if input.size % gpt::SECTOR != 0 || table.alternate_lba != table.total_sectors - 1 {
        return Err(fail("backup GPT is not at the end of the image"));
    }
    let detected = detect_target_from_gpt(&table)?;
    if let Some(expected) = opts.expect_target
        && expected != detected
    {
        return Err(fail(format!(
            "expected {} medium, found {} partition layout",
            expected.slug(),
            detected.slug()
        )));
    }
    let target_arches = detected.arches();
    let mut guids = BTreeSet::new();
    guids.insert(table.disk_guid);
    for p in &table.partitions {
        if !guids.insert(p.unique_guid) {
            return Err(fail(format!("GUID {} is not unique", p.unique_guid)));
        }
    }
    checks.push("gpt: protective MBR, both headers and entry arrays valid".into());
    checks.push(format!(
        "gpt: {} layout ({} partitions: ESP + {} root/verity), 1 MiB aligned",
        detected.slug(),
        table.partitions.len(),
        target_arches
            .iter()
            .map(|a| arch_name(*a))
            .collect::<Vec<_>>()
            .join(" + ")
    ));
    checks.push("gpt: disk and partition GUIDs unique".into());

    let esp_part = &table.partitions[0];
    let min_esp = detected.min_esp_bytes();
    if esp_part.size() < min_esp {
        return Err(fail(format!(
            "ESP is {} MiB, smaller than the {} MiB minimum for {} media",
            esp_part.size() / MIB,
            min_esp / MIB,
            detected.slug()
        )));
    }
    let esp_report = esp::read_report(image, esp_part.offset(), esp_part.size(), "ESP")?;
    if esp_report.fat_type != "FAT32" {
        return Err(fail(format!(
            "ESP is {}, expected FAT32",
            esp_report.fat_type
        )));
    }
    if esp_report.free_bytes < esp::MIN_FREE_BYTES {
        return Err(fail(format!(
            "ESP has {} bytes free, need at least {}",
            esp_report.free_bytes,
            esp::MIN_FREE_BYTES
        )));
    }
    checks.push(format!(
        "esp: FAT32, {} MiB, {} MiB free",
        esp_part.size() / MIB,
        esp_report.free_bytes / MIB
    ));

    // Architecture isolation on the ESP: single-arch media MUST NOT carry
    // foreign-architecture fallback loaders or recovery UKIs.
    for foreign in ARCHES.iter().filter(|a| !target_arches.contains(a)) {
        let foreign_menu = match foreign {
            CpuArch::Aarch64 => paths::BOOT_AA64,
            _ => paths::BOOT_X64,
        };
        if esp_report.file(foreign_menu).is_some() {
            return Err(fail(format!(
                "{} medium contains foreign-architecture loader {foreign_menu}",
                detected.slug()
            )));
        }
        let foreign_uki = slot_uki_path("slot-a", *foreign);
        if esp_report.file(&foreign_uki).is_some() {
            return Err(fail(format!(
                "{} medium contains foreign-architecture UKI {foreign_uki}",
                detected.slug()
            )));
        }
    }

    // Recovery manifest and policy use the shared sbm-common types.
    let manifest_bytes = read_esp_file(image, esp_part, paths::RECOVERY_MANIFEST, 1 << 20)?;
    let manifest: RecoveryManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| fail(format!("recovery manifest: {e}")))?;
    if manifest.schema_version != sbm_types::SCHEMA_VERSION_V1 || manifest.active_slot != "slot-a" {
        return Err(fail(
            "recovery manifest must be schema 1.0 with active_slot slot-a",
        ));
    }
    if manifest.slots.len() != target_arches.len() {
        return Err(fail(format!(
            "recovery manifest lists {} slot(s), expected {} for {} media",
            manifest.slots.len(),
            target_arches.len(),
            detected.slug()
        )));
    }
    let policy_bytes = read_esp_file(image, esp_part, paths::POLICY, 1 << 20)?;
    let policy: BootPolicy =
        serde_json::from_slice(&policy_bytes).map_err(|e| fail(format!("policy: {e}")))?;
    if policy.schema_version != sbm_types::SCHEMA_VERSION_V1 || policy.allow_remote_boot_select {
        return Err(fail(
            "policy must be schema 1.0 with remote selection disabled",
        ));
    }
    if policy.one_shot.is_some() && !opts.expect_lab {
        return Err(fail("a one-shot policy is only allowed on lab media"));
    }
    checks.push("esp: recovery manifest and policy parse as sbm-common 1.0".into());

    let media_bytes = read_esp_file(image, esp_part, paths::MEDIA, 1 << 20)?;
    let media: MediaDescription =
        serde_json::from_slice(&media_bytes).map_err(|e| fail(format!("media.json: {e}")))?;
    if media.schema != MEDIA_SCHEMA {
        return Err(fail(format!("media.json schema {}", media.schema)));
    }
    if !media.target.is_empty() && media.target != detected.slug() {
        return Err(fail(format!(
            "media.json declares target {:?}, but GPT layout is {}",
            media.target,
            detected.slug()
        )));
    }
    if !media.architectures.is_empty() {
        let expected_names: Vec<String> = target_arches
            .iter()
            .map(|a| arch_name(*a).to_string())
            .collect();
        if media.architectures != expected_names {
            return Err(fail(format!(
                "media.json declares architectures {:?}, expected {:?}",
                media.architectures, expected_names
            )));
        }
    }
    if detected.is_experimental() && !media.target.is_empty() && !media.experimental {
        return Err(fail(
            "dualarch media.json must be labelled experimental: true per ADR-009",
        ));
    }
    let fixture = media.components.iter().any(|c| c.fixture);
    if fixture != media.warning.is_some() || fixture != media.candidate.starts_with("fixture") {
        return Err(fail("media.json fixture labelling is inconsistent"));
    }
    if let Some(expected) = opts.expect_fixture
        && expected != fixture
    {
        return Err(fail(format!(
            "expected a {} medium, found {}",
            if expected { "fixture" } else { "release" },
            media.candidate
        )));
    }
    for record in &media.files {
        let found = esp_report
            .file(&record.path)
            .ok_or_else(|| fail(format!("media.json lists missing {}", record.path)))?;
        if found.sha256 != record.sha256 || found.size != record.size {
            return Err(fail(format!("{} differs from media.json", record.path)));
        }
    }
    for file in &esp_report.files {
        let listed = media
            .files
            .iter()
            .any(|r| r.path.eq_ignore_ascii_case(&file.path));
        if !listed && !file.path.eq_ignore_ascii_case(paths::MEDIA) {
            return Err(fail(format!(
                "{} is on the ESP but not in media.json",
                file.path
            )));
        }
    }
    for record in &media.partitions {
        let p = table
            .partitions
            .iter()
            .find(|p| p.number == record.number)
            .ok_or_else(|| {
                fail(format!(
                    "media.json lists missing partition {}",
                    record.number
                ))
            })?;
        if p.unique_guid.to_string() != record.partuuid || p.size() != record.bytes {
            return Err(fail(format!(
                "partition {} differs from media.json",
                p.number
            )));
        }
        if let Some(expected) = &record.sha256 {
            let actual = crate::io::sha256_range(image, p.offset(), p.size())
                .map_err(|e| MediaError::io(path, e))?;
            if &actual != expected {
                return Err(fail(format!(
                    "partition {} bytes differ from media.json",
                    p.number
                )));
            }
        }
    }
    checks.push("esp: media.json matches every ESP file and partition digest".into());

    let mut arches = Vec::new();
    for (i, arch) in target_arches.iter().enumerate() {
        let name = arch_name(*arch);
        let menu_path = match arch {
            CpuArch::Aarch64 => paths::BOOT_AA64,
            _ => paths::BOOT_X64,
        };
        let menu = read_esp_file(image, esp_part, menu_path, 64 << 20)?;
        pe::require_efi_app(&menu, *arch, menu_path)?;
        let uki_path = slot_uki_path("slot-a", *arch);
        let uki = read_esp_file(image, esp_part, &uki_path, crate::core_input::UKI_LIMIT)?;
        let uki_info = pe::inspect_uki(&uki, *arch, &uki_path)?;
        let uki_sha = sha256_hex(&uki);
        let descriptor = manifest
            .slots
            .iter()
            .find(|s| s.uki_efi_path.eq_ignore_ascii_case(&efi_path(&uki_path)))
            .ok_or_else(|| fail(format!("recovery manifest has no entry for {uki_path}")))?;
        if descriptor.slot_name != "slot-a" || !descriptor.healthy {
            return Err(fail(format!("{name} descriptor must be a healthy slot-a")));
        }
        if !descriptor.sha256.eq_ignore_ascii_case(&uki_sha) {
            return Err(fail(format!(
                "{uki_path} digest differs from the recovery manifest"
            )));
        }
        let root = &table.partitions[1 + 2 * i];
        let hash = &table.partitions[2 + 2 * i];
        let (data_uuid, hash_uuid) = verity::partuuids_from_roothash(&uki_info.roothash)
            .ok_or_else(|| fail("bad roothash"))?;
        if root.unique_guid != data_uuid || hash.unique_guid != hash_uuid {
            return Err(fail(format!(
                "{name}: roothash halves do not name partitions {} and {}",
                root.number, hash.number
            )));
        }
        let mut recomputed = false;
        let erofs_bytes;
        if opts.skip_verity {
            let raw = crate::io::read_vec_at(image, hash.offset(), verity::SUPERBLOCK_SIZE)
                .map_err(|e| MediaError::io(path, e))?;
            let sb = verity::parse_superblock(&raw, name)?;
            erofs_bytes =
                erofs::inspect(image, root.offset(), sb.data_bytes(), name)?.filesystem_bytes;
        } else {
            let report = verity::verify(
                image,
                root.offset(),
                root.size(),
                image,
                hash.offset(),
                hash.size(),
                name,
            )?;
            if report.root_hash != uki_info.roothash {
                return Err(fail(format!(
                    "{name}: recomputed root hash differs from the UKI"
                )));
            }
            recomputed = true;
            erofs_bytes =
                erofs::inspect(image, root.offset(), report.data_bytes, name)?.filesystem_bytes;
        }
        checks.push(format!(
            "{name}: menu PE {:#06x}, UKI PE {:#06x}, manifest digest, PARTUUIDs from roothash{}",
            pe::machine_for(*arch).unwrap_or(0),
            uki_info.machine,
            if recomputed {
                ", dm-verity tree recomputed"
            } else {
                ""
            }
        ));
        arches.push(ArchReport {
            arch: name.into(),
            menu_sha256: sha256_hex(&menu),
            menu_bytes: menu.len() as u64,
            uki_sha256: uki_sha,
            uki_bytes: uki.len() as u64,
            roothash: uki_info.roothash.clone(),
            root_partuuid: root.unique_guid.to_string(),
            verity_partuuid: hash.unique_guid.to_string(),
            verity_recomputed: recomputed,
            erofs_bytes,
            os_release: uki_info.os_release.clone(),
            cmdline: uki_info.cmdline.clone(),
        });
    }
    Ok(VerifyReport {
        image_bytes: input.size,
        candidate: media.candidate.clone(),
        profile: media.profile.clone(),
        target: detected.slug().into(),
        experimental: detected.is_experimental(),
        fixture,
        gpt: table,
        esp: esp_report,
        arches,
        checks,
    })
}
