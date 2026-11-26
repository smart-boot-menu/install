//! Install-owned metadata documents: the on-ESP media description and the
//! build receipt. Shared contracts (RecoveryManifest, BootPolicy,
//! ReleaseManifest) come from sbm-common and are not redefined here.

use serde::{Deserialize, Serialize};

pub const MEDIA_SCHEMA: &str = "sbm-install.media.v1";
pub const RECEIPT_SCHEMA: &str = "sbm-install.build-receipt.v1";
pub const FIXTURE_WARNING: &str =
    "FIXTURE MEDIA: the recovery slots hold labelled test stand-ins, not SBM Core";

/// Paths on the ESP, relative to the volume root.
pub mod paths {
    pub const BOOT_X64: &str = "EFI/BOOT/BOOTX64.EFI";
    pub const BOOT_AA64: &str = "EFI/BOOT/BOOTAA64.EFI";
    pub const RECOVERY_MANIFEST: &str = "EFI/sbm/recovery/manifest.json";
    pub const POLICY: &str = "EFI/sbm/policy.json";
    pub const MEDIA: &str = "EFI/sbm/media.json";
    pub const STATE_DIR: &str = "EFI/sbm/state";
    pub const HANDOFF_DIR: &str = "EFI/sbm/handoff";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentRecord {
    pub role: String,
    pub arch: String,
    pub source: String,
    pub revision: String,
    pub version: String,
    pub sha256: String,
    pub fixture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roothash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionRecord {
    pub number: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub type_guid: String,
    pub partuuid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// `\EFI\sbm\media.json`: what this medium is and what it contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDescription {
    pub schema: String,
    pub release_version: String,
    pub channel: String,
    pub candidate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub source_date_epoch: i64,
    pub sbm_common_revision: String,
    pub components: Vec<ComponentRecord>,
    pub partitions: Vec<PartitionRecord>,
    pub files: Vec<FileRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputRecord {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRecord {
    pub name: String,
    pub version: String,
    pub zstd_library: String,
    pub zstd_level: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspRecord {
    pub fat_type: String,
    pub volume_id: String,
    pub volume_label: String,
    pub bytes: u64,
    pub free_bytes: u64,
    pub files: Vec<FileRecord>,
}

/// `build-receipt.json`: everything needed to reproduce and audit the
/// candidate. Contains no host names, user names or wall-clock times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReceipt {
    pub schema: String,
    pub release_version: String,
    pub channel: String,
    pub candidate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub source_date_epoch: i64,
    pub git_commit: String,
    pub sbm_common_revision: String,
    pub lock_sha256: String,
    pub tool: ToolRecord,
    pub components: Vec<ComponentRecord>,
    pub disk_guid: String,
    pub sector_size: u64,
    pub partitions: Vec<PartitionRecord>,
    pub esp: EspRecord,
    pub verified: Vec<String>,
    pub outputs: Vec<OutputRecord>,
}

/// `sha256sum`-compatible sidecar text.
pub fn sidecar(sha256: &str, filename: &str) -> String {
    format!("{sha256}  {filename}\n")
}

pub fn parse_sidecar(text: &str) -> Option<(String, String)> {
    let line = text.lines().next()?;
    let (hash, name) = line.split_once("  ")?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((
        hash.to_ascii_lowercase(),
        name.trim_start_matches('*').to_string(),
    ))
}

pub fn to_json(value: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut out = serde_json::to_vec_pretty(value)?;
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_round_trips() {
        let text = sidecar(&"ab".repeat(32), "x.raw");
        assert_eq!(
            parse_sidecar(&text),
            Some(("ab".repeat(32), "x.raw".into()))
        );
        assert_eq!(parse_sidecar("nothex  x"), None);
    }
}
