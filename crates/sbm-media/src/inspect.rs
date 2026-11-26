//! Read-only inspection of any disk image file: partition table, FAT
//! contents, EFI binaries, dm-verity superblocks and EROFS roots. Unlike
//! [`crate::verify`], nothing here assumes the SBM layout; irregularities
//! are reported, not fatal.

use std::path::Path;

use serde::Serialize;

use crate::erofs;
use crate::error::Result;
use crate::esp::{self, EspFile};
use crate::gpt::{self, Gpt, types};
use crate::io::read_vec_at;
use crate::pe;
use crate::safety::open_regular_input;
use crate::verity;

#[derive(Debug, Clone, Serialize)]
pub struct EfiBinary {
    pub path: String,
    pub machine: String,
    pub subsystem: u16,
    pub uki: bool,
    pub sbat: bool,
    pub signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roothash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FatSummary {
    pub fat_type: String,
    pub volume_label: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub files: Vec<EspFile>,
    pub efi_binaries: Vec<EfiBinary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PartitionSummary {
    pub number: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub type_guid: String,
    pub partuuid: String,
    pub offset: u64,
    pub bytes: u64,
    pub attributes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fat: Option<FatSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verity: Option<verity::Superblock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erofs: Option<erofs::ErofsInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageSummary {
    pub path: String,
    pub bytes: u64,
    pub gpt: Option<Gpt>,
    pub gpt_error: Option<String>,
    pub partitions: Vec<PartitionSummary>,
}

fn machine_name(machine: u16) -> String {
    match machine {
        pe::MACHINE_X86_64 => "x86_64".into(),
        pe::MACHINE_AARCH64 => "aarch64".into(),
        0x014c => "ia32".into(),
        0x5064 => "riscv64".into(),
        other => format!("{other:#06x}"),
    }
}

fn looks_fat(raw: &[u8]) -> bool {
    raw.len() >= 512
        && raw[510] == 0x55
        && raw[511] == 0xAA
        && (raw[0] == 0xEB || raw[0] == 0xE9)
        && (&raw[82..87] == b"FAT32" || &raw[54..59] == b"FAT16" || &raw[54..59] == b"FAT12")
}

/// Inspect a FAT volume and every `.efi` file on it (up to 1 GiB each).
pub fn inspect_fat(file: &std::fs::File, offset: u64, len: u64) -> Result<FatSummary> {
    let report = esp::read_report(file, offset, len, "FAT")?;
    let mut efi_binaries = Vec::new();
    for f in &report.files {
        if !f.path.to_ascii_lowercase().ends_with(".efi") || f.size > 1 << 30 {
            continue;
        }
        let Some(bytes) = esp::read_file(file, offset, len, &f.path, 1 << 30, "FAT")? else {
            continue;
        };
        let Ok(info) = pe::parse(&bytes, &f.path) else {
            continue;
        };
        let cmdline = info.section_bytes(&bytes, ".cmdline").map(|b| {
            String::from_utf8_lossy(b)
                .trim_end_matches(['\0', '\n'])
                .to_string()
        });
        let roothash = cmdline.as_ref().and_then(|c| {
            c.split_ascii_whitespace()
                .find_map(|a| a.strip_prefix("roothash=").map(str::to_string))
        });
        efi_binaries.push(EfiBinary {
            path: f.path.clone(),
            machine: machine_name(info.machine),
            subsystem: info.subsystem,
            uki: info.has_section(".linux"),
            sbat: info.has_section(".sbat"),
            signed: info.signed,
            roothash,
            cmdline,
        });
    }
    Ok(FatSummary {
        fat_type: report.fat_type,
        volume_label: report.volume_label,
        free_bytes: report.free_bytes,
        total_bytes: report.total_bytes,
        files: report.files,
        efi_binaries,
    })
}

pub fn inspect_image(path: &Path) -> Result<ImageSummary> {
    let input = open_regular_input(path)?;
    let file = &input.file;
    let mut summary = ImageSummary {
        path: path.display().to_string(),
        bytes: input.size,
        gpt: None,
        gpt_error: None,
        partitions: Vec::new(),
    };
    let table = match gpt::read_gpt(file, input.size, &path.display().to_string()) {
        Ok(t) => t,
        Err(e) => {
            summary.gpt_error = Some(e.to_string());
            return Ok(summary);
        }
    };
    let sector = table.sector_size;
    for p in &table.partitions {
        let offset = p.first_lba * sector;
        let bytes = (p.last_lba + 1 - p.first_lba) * sector;
        let mut ps = PartitionSummary {
            number: p.number,
            name: p.name.clone(),
            type_name: p.type_name().into(),
            type_guid: p.type_guid.to_string(),
            partuuid: p.unique_guid.to_string(),
            offset,
            bytes,
            attributes: format!("{:#018x}", p.attributes),
            fat: None,
            verity: None,
            erofs: None,
            notes: Vec::new(),
        };
        if offset + bytes > input.size {
            ps.notes.push("partition extends beyond the image".into());
            summary.partitions.push(ps);
            continue;
        }
        let head = read_vec_at(file, offset, 4096.min(bytes as usize)).unwrap_or_default();
        if looks_fat(&head) {
            match inspect_fat(file, offset, bytes) {
                Ok(fat) => ps.fat = Some(fat),
                Err(e) => ps.notes.push(format!("FAT unreadable: {e}")),
            }
        }
        if head.len() >= verity::SUPERBLOCK_SIZE && head.starts_with(b"verity\0\0") {
            match verity::parse_superblock(&head, "partition") {
                Ok(sb) => ps.verity = Some(sb),
                Err(e) => ps.notes.push(e.to_string()),
            }
        }
        if head.len() >= 1024 + 0x80
            && let Ok(info) = erofs::parse_superblock(&head[1024..1024 + 0x80], "partition")
        {
            ps.erofs = Some(info);
        }
        if p.type_guid == types::esp() && ps.fat.is_none() {
            ps.notes
                .push("ESP type without a readable FAT filesystem".into());
        }
        summary.partitions.push(ps);
    }
    summary.gpt = Some(table);
    Ok(summary)
}
