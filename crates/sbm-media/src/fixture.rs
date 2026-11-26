//! Labelled stand-ins for SBM Core disk images.
//!
//! A fixture Core disk has the same shape as the mkosi output the packer
//! consumes: a GPT with an ESP, a native root partition and its dm-verity
//! hash partition, PARTUUIDs derived from the root hash, and a UKI on the
//! ESP whose `.cmdline` names that root hash. The UKI is sbm-uefi's own
//! fixture application (it prints `SBM_MARK fixture_started` and returns)
//! with `.osrel`, `.cmdline` and a placeholder `.linux` section appended.
//! The root partition holds an EROFS superblock and labelled filler, not an
//! operating system. Every name, label and os-release field says FIXTURE.

use std::path::Path;

use sbm_types::CpuArch;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::core_input::{fallback_name, root_type, slot_uki_path, verity_type};
use crate::error::{MediaError, Result};
use crate::esp::{self, EspContents};
use crate::gpt::{self, ATTR_READ_ONLY, GptPartition, Guid, SECTOR, types};
use crate::io::{MIB, align_up, sha256_file, sha256_hex, write_at};
use crate::lock::arch_name;
use crate::pe;
use crate::safety::create_staged_output;
use crate::verity::{self, Superblock};

pub const FIXTURE_BANNER: &str = "SBM INSTALL FIXTURE ROOT - NOT SBM CORE\n";
pub const FIXTURE_LINUX: &[u8] = b"SBM INSTALL FIXTURE: this section is not a Linux kernel\n";

#[derive(Debug, Clone)]
pub struct CoreFixtureSpec {
    pub arch: CpuArch,
    /// sbm-uefi `sbm-fixture-<arch>.efi`.
    pub base_efi: Vec<u8>,
    pub version: String,
    pub source_date_epoch: i64,
    pub data_mib: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreFixtureSummary {
    pub arch: String,
    pub image_sha256: String,
    pub image_bytes: u64,
    pub uki_sha256: String,
    pub roothash: String,
    pub cmdline: String,
}

fn filler(arch: CpuArch, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 0u64;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(b"sbm-install fixture root ");
        h.update(arch_name(arch).as_bytes());
        h.update(counter.to_le_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// A minimal PE32+ EFI application: valid headers, NX-compatible, one
/// 16-byte `.text` section of zeros. It is not bootable and is never shipped;
/// it lets tests drive the whole packer without sbm-uefi binaries. The header
/// area leaves room for [`pe::append_sections`].
pub fn synthetic_efi_app(machine: u16) -> Vec<u8> {
    let mut d = vec![0u8; 0x600];
    d[0..2].copy_from_slice(b"MZ");
    d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    d[0x80..0x84].copy_from_slice(b"PE\0\0");
    d[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    d[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    d[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    let oh = 0x98;
    d[oh..oh + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    d[oh + 32..oh + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    d[oh + 36..oh + 40].copy_from_slice(&0x200u32.to_le_bytes());
    d[oh + 56..oh + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    d[oh + 60..oh + 64].copy_from_slice(&0x400u32.to_le_bytes());
    d[oh + 68..oh + 70].copy_from_slice(&pe::SUBSYSTEM_EFI_APPLICATION.to_le_bytes());
    d[oh + 70..oh + 72].copy_from_slice(&0x0160u16.to_le_bytes());
    d[oh + 108..oh + 112].copy_from_slice(&16u32.to_le_bytes());
    let st = oh + 240;
    d[st..st + 5].copy_from_slice(b".text");
    d[st + 8..st + 12].copy_from_slice(&0x10u32.to_le_bytes());
    d[st + 12..st + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    d[st + 16..st + 20].copy_from_slice(&0x200u32.to_le_bytes());
    d[st + 20..st + 24].copy_from_slice(&0x400u32.to_le_bytes());
    d
}

pub fn fixture_os_release(arch: CpuArch, version: &str) -> String {
    format!(
        "NAME=\"SBM install fixture\"\nID=sbm-fixture\nPRETTY_NAME=\"FIXTURE - NOT SBM CORE ({})\"\nIMAGE_ID=sbm-core-fixture\nIMAGE_VERSION={version}\n",
        arch_name(arch)
    )
}

/// Build a fixture UKI from the sbm-uefi fixture application.
pub fn fixture_uki(
    base_efi: &[u8],
    arch: CpuArch,
    version: &str,
    roothash: &str,
) -> Result<(Vec<u8>, String)> {
    let info = pe::require_efi_app(base_efi, arch, "fixture base")?;
    if info.has_section(".linux") {
        return Err(MediaError::input("fixture base", "already a UKI"));
    }
    let cmdline = format!("sbm.fixture=1 sbm.slot=slot-a roothash={roothash}");
    let osrel = fixture_os_release(arch, version);
    let uki = pe::append_sections(
        base_efi,
        &[
            (".osrel", osrel.as_bytes()),
            (".cmdline", cmdline.as_bytes()),
            (".linux", FIXTURE_LINUX),
        ],
        "fixture base",
    )?;
    Ok((uki, cmdline))
}

/// Write a fixture Core disk image to `out`.
pub fn build_core_fixture(spec: &CoreFixtureSpec, out: &Path) -> Result<CoreFixtureSummary> {
    let arch = spec.arch;
    let name = arch_name(arch);
    let data_bytes = spec.data_mib.max(1) * MIB;
    let block = 4096u32;

    let staged = create_staged_output(out, &[])?;
    let file = &staged.file;
    let esp_sectors = esp::MIN_ESP_BYTES / SECTOR;
    let esp_first = 2048;
    let root_first = esp_first + esp_sectors;
    let root_sectors = data_bytes / SECTOR;

    // Root data: banner, EROFS superblock, deterministic filler.
    let mut data = filler(arch, data_bytes as usize);
    data[..FIXTURE_BANNER.len()].copy_from_slice(FIXTURE_BANNER.as_bytes());
    let blocks = (data_bytes / u64::from(block)) as u32;
    let sb_bytes = crate::erofs::fixture_superblock(blocks, "SBM-FIXTURE");
    let erofs_at = crate::erofs::SUPERBLOCK_OFFSET as usize;
    data[erofs_at..erofs_at + sb_bytes.len()].copy_from_slice(&sb_bytes);

    let salt = hex::encode(Sha256::digest(format!("sbm-install fixture salt {name}")));
    let uuid_bytes = Guid::derive("fixture-verity-uuid", &[name.as_bytes()]).text_order();
    let sb = Superblock {
        version: 1,
        hash_type: 1,
        uuid: format!(
            "{}-{}-{}-{}-{}",
            hex::encode(&uuid_bytes[0..4]),
            hex::encode(&uuid_bytes[4..6]),
            hex::encode(&uuid_bytes[6..8]),
            hex::encode(&uuid_bytes[8..10]),
            hex::encode(&uuid_bytes[10..16])
        ),
        algorithm: "sha256".into(),
        data_block_size: block,
        hash_block_size: block,
        data_blocks: data_bytes / u64::from(block),
        salt,
    };
    let hash_len = verity::hash_device_len(&sb)?;
    let verity_first = align_up(root_first + root_sectors, 2048);
    let verity_sectors = align_up(hash_len, u64::from(block)) / SECTOR;
    let total = align_up(verity_first + verity_sectors + 1 + gpt::ENTRY_SECTORS, 2048);
    file.set_len(total * SECTOR)
        .map_err(|e| MediaError::io(out, e))?;
    write_at(file, root_first * SECTOR, &data).map_err(|e| MediaError::io(out, e))?;
    let (device, roothash) = verity::build_hash_device(file, root_first * SECTOR, &sb)?;
    write_at(file, verity_first * SECTOR, &device).map_err(|e| MediaError::io(out, e))?;

    let (uki, cmdline) = fixture_uki(&spec.base_efi, arch, &spec.version, &roothash)?;
    let mut contents = EspContents::default();
    contents.add_file(&format!("EFI/BOOT/{}", fallback_name(arch)), uki.clone());
    contents.add_file(&slot_uki_path("slot-a", arch), uki.clone());
    let volume_id = u32::from_le_bytes({
        let g = Guid::derive("fixture-fat", &[name.as_bytes()]).0;
        [g[0], g[1], g[2], g[3]]
    });
    esp::build(
        file,
        esp_first * SECTOR,
        esp_sectors * SECTOR,
        volume_id,
        "FIXTURE",
        spec.source_date_epoch,
        &contents,
    )?;

    let (data_uuid, hash_uuid) = verity::partuuids_from_roothash(&roothash)
        .ok_or_else(|| MediaError::Layout("bad fixture roothash".into()))?;
    let type_label = match arch {
        CpuArch::Aarch64 => "root-arm64",
        _ => "root-x86-64",
    };
    let parts = vec![
        GptPartition {
            number: 1,
            type_guid: types::esp(),
            unique_guid: Guid::derive("fixture-esp", &[name.as_bytes()]),
            first_lba: esp_first,
            last_lba: esp_first + esp_sectors - 1,
            attributes: 0,
            name: "esp".into(),
        },
        GptPartition {
            number: 2,
            type_guid: root_type(arch),
            unique_guid: data_uuid,
            first_lba: root_first,
            last_lba: root_first + root_sectors - 1,
            attributes: ATTR_READ_ONLY,
            name: type_label.into(),
        },
        GptPartition {
            number: 3,
            type_guid: verity_type(arch),
            unique_guid: hash_uuid,
            first_lba: verity_first,
            last_lba: verity_first + verity_sectors - 1,
            attributes: ATTR_READ_ONLY,
            name: format!("{type_label}-verity"),
        },
    ];
    gpt::write_gpt(
        file,
        total,
        Guid::derive("fixture-disk", &[name.as_bytes()]),
        &parts,
    )?;
    let image_sha256 = sha256_file(file).map_err(|e| MediaError::io(out, e))?;
    staged.commit()?;
    Ok(CoreFixtureSummary {
        arch: name.into(),
        image_sha256,
        image_bytes: total * SECTOR,
        uki_sha256: sha256_hex(&uki),
        roothash,
        cmdline,
    })
}
