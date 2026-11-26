//! `\EFI\sbm\install.json`: what an installation added, so that it can be
//! removed again without guessing. Written last during an install; its
//! absence means the install did not complete.

use serde::{Deserialize, Serialize};

use sbm_media::metadata::FileRecord;

pub const RECEIPT_SCHEMA: &str = "sbm-install.install-receipt.v1";
pub const RECEIPT_PATH: &str = "EFI/sbm/install.json";

/// Directories the menu and Core write at run time. Their contents belong to
/// SBM even though no receipt lists them (spec 03, ADR-004).
pub const RUNTIME_DIRS: [&str; 2] = ["EFI/sbm/state", "EFI/sbm/handoff"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptPartition {
    pub role: String,
    pub number: u32,
    pub partuuid: String,
    pub type_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReceipt {
    pub schema: String,
    pub plan_id: String,
    pub tool_version: String,
    pub release_version: String,
    pub candidate: String,
    pub fixture: bool,
    pub arch: String,
    pub media_sha256: String,
    /// Files this installation created, excluding the receipt itself.
    pub files: Vec<FileRecord>,
    /// Directories this installation created, parents first.
    pub dirs: Vec<String>,
    pub partitions: Vec<ReceiptPartition>,
}
