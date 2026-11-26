//! Read-only discovery of a disk image: identity, partition table, contents
//! and protection classes.
//!
//! Discovery only ever opens ordinary files through
//! [`sbm_media::safety::open_regular_input`], which rejects device nodes,
//! raw-disk namespaces and symlinks. Real disks are out of scope for this
//! milestone; the identity rules for them are documented in
//! `docs/SAFETY.md` and in [`stable_id_for`].

use std::path::Path;

use serde::Serialize;

use sbm_media::gpt::{self, Gpt, GptPartition, MbrKind, types};
use sbm_media::safety::open_regular_input;
use sbm_media::{MediaError, Result};
use sbm_types::{DiskBus, DiskIdentity, PartitionProtectionClass};

use crate::detect::{self, Content};
use crate::esp_scan::{self, EspInspection};

pub const DISK_REPORT_SCHEMA: &str = "sbm-install.disk-report.v1";

#[derive(Debug, Clone, Serialize)]
pub struct TableSummary {
    pub disk_guid: String,
    pub sector_size: u64,
    pub total_sectors: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub entry_count: u32,
    pub mbr: String,
    pub primary_valid: bool,
    pub backup_valid: bool,
    pub problems: Vec<String>,
    /// Digest of the entries, used as the plan's concurrency lock.
    pub table_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Extent {
    pub first_lba: u64,
    pub last_lba: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredPartition {
    pub number: u32,
    pub name: String,
    pub type_guid: String,
    pub type_name: String,
    pub partuuid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub size_bytes: u64,
    pub attributes: String,
    pub content: Content,
    pub protection: PartitionProtectionClass,
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esp: Option<EspInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esp_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredDisk {
    pub schema: String,
    pub source: String,
    pub identity: DiskIdentity,
    pub table: TableSummary,
    pub partitions: Vec<DiscoveredPartition>,
    pub free_extents: Vec<Extent>,
    pub notes: Vec<String>,
    #[serde(skip)]
    pub gpt: Gpt,
}

impl DiscoveredDisk {
    pub fn esps(&self) -> impl Iterator<Item = &DiscoveredPartition> {
        self.partitions
            .iter()
            .filter(|p| p.type_guid == types::esp().to_string())
    }

    pub fn partition(&self, partuuid: &str) -> Option<&DiscoveredPartition> {
        self.partitions
            .iter()
            .find(|p| p.partuuid.eq_ignore_ascii_case(partuuid))
    }

    pub fn has_content(&self, pred: impl Fn(&Content) -> bool) -> bool {
        self.partitions.iter().any(|p| pred(&p.content))
    }
}

/// Stable identity in spec 04 priority order: WWN, then EUI-64, then the
/// GPT disk GUID, then a model/serial digest. Disk image files only ever
/// have the GPT GUID.
pub fn stable_id_for(
    wwn: Option<&str>,
    eui64: Option<&str>,
    gpt_guid: Option<&str>,
    model_serial_hash: Option<&str>,
) -> Option<String> {
    wwn.map(|w| format!("wwn:{}", w.to_ascii_lowercase()))
        .or_else(|| eui64.map(|e| format!("eui64:{}", e.to_ascii_lowercase())))
        .or_else(|| gpt_guid.map(|g| format!("gpt:{}", g.to_ascii_lowercase())))
        .or_else(|| model_serial_hash.map(|h| format!("model-serial:{h}")))
}

fn mbr_name(kind: &MbrKind) -> String {
    format!("{kind:?}").to_ascii_lowercase()
}

fn is_apple_type(g: &gpt::Guid) -> bool {
    [types::apple_apfs(), types::apple_hfs(), types::apple_boot()].contains(g)
}

fn classify(
    p: &GptPartition,
    content: &Content,
    esp: Option<&EspInspection>,
) -> (PartitionProtectionClass, Vec<String>) {
    use PartitionProtectionClass as C;
    let mut reasons = Vec::new();
    if is_apple_type(&p.type_guid) || content.is_apple() {
        reasons
            .push("Apple partition: installation on Apple layouts is delegated to sbm-as".into());
        return (C::ProtectedAppleSystem, reasons);
    }
    if content.is_encrypted() || p.type_guid == types::linux_luks() {
        reasons.push(format!(
            "encrypted volume ({content:?}); never opened, resized or written"
        ));
        return (C::ProtectedEncrypted, reasons);
    }
    if p.type_guid == types::esp() {
        return match esp {
            Some(e) if e.loaders.iter().any(|l| l.kind.is_foreign()) => {
                reasons.push(format!(
                    "ESP holds {} boot loader(s) of other systems; files are added, never replaced",
                    e.foreign_loaders().count()
                ));
                (C::ProtectedEsp, reasons)
            }
            Some(_) => {
                reasons.push("ESP without foreign boot loaders".into());
                (C::Normal, reasons)
            }
            None => {
                reasons.push("ESP type but not a readable FAT volume".into());
                (C::ProtectedEsp, reasons)
            }
        };
    }
    if p.type_guid == types::windows_recovery() || p.type_guid == types::microsoft_reserved() {
        reasons.push("Windows-owned partition; never modified".into());
    }
    if p.attributes & gpt::ATTR_REQUIRED != 0 {
        reasons.push("platform-required attribute set; never modified".into());
    }
    (C::Normal, reasons)
}

/// Discover a disk image file. Never writes.
pub fn discover(path: &Path) -> Result<DiscoveredDisk> {
    let input = open_regular_input(path)?;
    let file = &input.file;
    let read_only = input
        .file
        .metadata()
        .map(|m| m.permissions().readonly())
        .unwrap_or(true);
    match gpt::detect_sector_size(file, input.size) {
        Some(gpt::SECTOR) => {}
        Some(other) => {
            return Err(MediaError::Input {
                what: path.display().to_string(),
                reason: format!(
                    "{other}-byte logical sectors are not supported yet; only 512-byte GPT disks"
                ),
            });
        }
        None => {
            return Err(MediaError::Input {
                what: path.display().to_string(),
                reason: "no GPT found; MBR-only and unpartitioned disks are not supported".into(),
            });
        }
    }
    let table = gpt::read_gpt(file, input.size, "target")?;
    let mut partitions = Vec::new();
    for p in &table.partitions {
        let content =
            detect::detect(file, p.offset(), p.size()).map_err(|e| MediaError::io(path, e))?;
        let (esp, esp_error) = if p.type_guid == types::esp() {
            match esp_scan::inspect(file, p.offset(), p.size()) {
                Ok(e) => (Some(e), None),
                Err(e) => (None, Some(e.to_string())),
            }
        } else {
            (None, None)
        };
        let (protection, reasons) = classify(p, &content, esp.as_ref());
        partitions.push(DiscoveredPartition {
            number: p.number,
            name: p.name.clone(),
            type_guid: p.type_guid.to_string(),
            type_name: p.type_name().to_string(),
            partuuid: p.unique_guid.to_string(),
            first_lba: p.first_lba,
            last_lba: p.last_lba,
            size_bytes: p.size(),
            attributes: format!("{:#018x}", p.attributes),
            content,
            protection,
            reasons,
            esp,
            esp_error,
        });
    }
    let free_extents = table
        .free_extents()
        .into_iter()
        .map(|(first, last)| Extent {
            first_lba: first,
            last_lba: last,
            bytes: (last - first + 1) * gpt::SECTOR,
        })
        .collect();
    let guid = table.disk_guid.to_string();
    let identity = DiskIdentity {
        stable_id: stable_id_for(None, None, Some(&guid), None).unwrap_or_default(),
        gpt_disk_guid: Some(guid.clone()),
        wwn_or_eui64: None,
        model: "disk image file".into(),
        serial_hash: None,
        size_bytes: input.size,
        logical_sector_size: gpt::SECTOR as u32,
        bus: DiskBus::Unknown,
        removable: false,
        read_only,
    };
    let notes = vec![
        "source is an ordinary disk image file; no device was opened".into(),
        "identity is the GPT disk GUID; image files have no WWN, EUI-64 or serial".into(),
    ];
    Ok(DiscoveredDisk {
        schema: DISK_REPORT_SCHEMA.into(),
        source: "image-file".into(),
        identity,
        table: TableSummary {
            disk_guid: guid,
            sector_size: table.sector_size,
            total_sectors: table.total_sectors,
            first_usable_lba: table.first_usable_lba,
            last_usable_lba: table.last_usable_lba,
            entry_count: table.entry_count,
            mbr: mbr_name(&table.mbr),
            primary_valid: table.primary_valid,
            backup_valid: table.backup_valid,
            problems: table.problems.clone(),
            table_sha256: table.table_sha256(),
        },
        partitions,
        free_extents,
        notes,
        gpt: table,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_id_priority() {
        assert_eq!(
            stable_id_for(Some("0x5000C500ABCD"), Some("e"), Some("g"), Some("h")).as_deref(),
            Some("wwn:0x5000c500abcd")
        );
        assert_eq!(
            stable_id_for(None, Some("00A0"), Some("g"), None).as_deref(),
            Some("eui64:00a0")
        );
        assert_eq!(
            stable_id_for(None, None, Some("ABC"), Some("h")).as_deref(),
            Some("gpt:abc")
        );
        assert_eq!(
            stable_id_for(None, None, None, Some("h")).as_deref(),
            Some("model-serial:h")
        );
        assert_eq!(stable_id_for(None, None, None, None), None);
    }
}
