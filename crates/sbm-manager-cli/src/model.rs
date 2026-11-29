//! Shared JSON/NDJSON contract between `sbm-manager-cli` and the `sbm-manager` UI.

use crate::bundle::BundleAppliedSummary;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// One existing partition on a removable USB target disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionInfo {
    pub device_id: String,
    pub volume_name: Option<String>,
    pub content: Option<String>,
    pub mount_point: Option<String>,
    pub size_bytes: u64,
}

/// Safe, validated external removable physical disk candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskInfo {
    /// Whole-disk identifier, e.g. `"disk4"`.
    pub device_id: String,
    /// Block device path, e.g. `"/dev/disk4"`.
    pub device_node: String,
    /// Raw character device path for unbuffered high-speed I/O, e.g. `"/dev/rdisk4"`.
    pub raw_node: String,
    /// Human-readable hardware name, e.g. `"Samsung Flash Drive Media"`.
    pub display_name: String,
    /// Media description from OS, e.g. `"Flash Drive"`.
    pub media_name: String,
    /// Transport protocol, e.g. `"USB"`.
    pub bus_protocol: String,
    /// Negotiated USB link rate in bits per second, when macOS reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_link_speed_bps: Option<u64>,
    /// Exact disk capacity in bytes.
    pub size_bytes: u64,
    /// Logical sector size in bytes (typically 512 or 4096).
    pub block_size: u64,
    pub removable: bool,
    pub external: bool,
    pub ejectable: bool,
    pub writable: bool,
    pub partition_scheme: Option<String>,
    pub partitions: Vec<PartitionInfo>,
}

impl DiskInfo {
    pub fn connection_summary(&self) -> String {
        if !self.bus_protocol.eq_ignore_ascii_case("USB") {
            return self.bus_protocol.clone();
        }
        match self.usb_link_speed_bps {
            Some(bps) if bps >= 1_000_000_000 => format!("USB link: {} Gb/s", bps / 1_000_000_000),
            Some(bps) => format!("USB link: {} Mb/s", bps as f64 / 1_000_000.0),
            None => "USB link speed unavailable".to_string(),
        }
    }

    pub fn has_slow_usb_link(&self) -> bool {
        self.usb_link_speed_bps.is_some_and(|bps| bps <= 12_000_000)
    }

    /// Compact human summary of current partitions/volumes for the erase warning.
    pub fn current_contents_summary(&self) -> String {
        if self.partitions.is_empty() {
            return self
                .partition_scheme
                .clone()
                .unwrap_or_else(|| "Empty / unpartitioned".to_string());
        }
        let labels: Vec<String> = self
            .partitions
            .iter()
            .map(|p| match (&p.volume_name, &p.content) {
                (Some(vol), Some(content)) if !vol.is_empty() => format!("{vol} ({content})"),
                (Some(vol), None) if !vol.is_empty() => vol.clone(),
                (_, Some(content)) if !content.is_empty() => format!("{} ({content})", p.device_id),
                _ => p.device_id.clone(),
            })
            .collect();
        labels.join(", ")
    }
}

/// Discovered or user-selected SBM bootable image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInfo {
    pub path: PathBuf,
    pub file_name: String,
    pub compressed: bool,
    pub file_size_bytes: u64,
    pub uncompressed_size_bytes: Option<u64>,
    pub arch: Option<String>,
    pub version: Option<String>,
    pub channel: Option<String>,
    pub profile: Option<String>,
    pub expected_compressed_sha256: Option<String>,
    pub expected_raw_sha256: Option<String>,
    pub manifest_path: Option<PathBuf>,
    pub manifest_verified: bool,
    pub source_commit: Option<String>,
}

impl ImageInfo {
    /// Primary label for UI cards and CLI listings.
    pub fn title(&self) -> String {
        match (&self.version, &self.arch) {
            (Some(v), Some(a)) => format!("SBM {v} ({a})"),
            (None, Some(a)) => format!("SBM ({a})"),
            _ => self.file_name.clone(),
        }
    }

    /// Expected SHA-256 digest of the file on disk (`.raw.zst` if compressed, `.raw` otherwise).
    pub fn expected_file_sha256(&self) -> Option<&str> {
        if self.compressed {
            self.expected_compressed_sha256.as_deref()
        } else {
            self.expected_raw_sha256.as_deref()
        }
    }
}

/// Output of `sbm-manager-cli verify-image`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResult {
    pub image_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub expected_sha256: Option<String>,
    pub matched: Option<bool>,
    pub manifest_path: Option<PathBuf>,
}

/// Discrete lifecycle stage of a flash operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashStage {
    Preparing,
    Unmounting,
    Flashing,
    Flushing,
    Verifying,
    Bundling,
    Ejecting,
    Done,
    Failed,
}

impl FlashStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Preparing => "Preparing",
            Self::Unmounting => "Unmounting USB",
            Self::Flashing => "Flashing image",
            Self::Flushing => "Flushing buffers",
            Self::Verifying => "Verifying read-back",
            Self::Bundling => "Applying bundle",
            Self::Ejecting => "Safely ejecting",
            Self::Done => "Verified & ready",
            Self::Failed => "Failed",
        }
    }
}

/// Final receipt emitted when flashing finishes cleanly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlashReceipt {
    pub image_path: PathBuf,
    pub target_label: String,
    pub raw_node: String,
    pub written_bytes: u64,
    pub compressed_bytes_read: Option<u64>,
    pub compressed_sha256: Option<String>,
    pub written_raw_sha256: String,
    pub readback_sha256: Option<String>,
    pub source_digest_matched: Option<bool>,
    pub readback_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_applied: Option<BundleAppliedSummary>,
    pub ejected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub elapsed_secs: f64,
    pub avg_write_bps: f64,
    pub avg_verify_bps: Option<f64>,
}

/// Line-delimited JSON event emitted by `sbm-manager-cli flash`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum FlashEvent {
    Stage {
        stage: FlashStage,
        message: String,
    },
    Progress {
        stage: FlashStage,
        bytes_done: u64,
        total_bytes: Option<u64>,
        compressed_bytes_read: Option<u64>,
        speed_bps: f64,
        eta_secs: Option<f64>,
        percent: Option<f32>,
    },
    Log {
        message: String,
    },
    Done {
        receipt: Box<FlashReceipt>,
    },
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report_path: Option<PathBuf>,
    },
}

/// Format byte counts concisely using binary MiB/GiB units.
pub fn format_bytes_binary(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format disk capacity using standard storage decimal units (matches macOS `diskutil`).
pub fn format_bytes_decimal(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const TB: f64 = 1_000_000_000_000.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format transfer throughput in MB/s (decimal).
pub fn format_speed_mbps(bps: f64) -> String {
    let mbps = bps / 1_000_000.0;
    if mbps >= 100.0 {
        format!("{mbps:.0} MB/s")
    } else if mbps >= 1.0 {
        format!("{mbps:.1} MB/s")
    } else {
        format!("{:.0} KB/s", bps / 1_000.0)
    }
}

/// Format shortened SHA-256 preview (`abcdef12...89012345`).
pub fn short_sha256(hex: &str) -> String {
    if hex.len() <= 20 {
        hex.to_string()
    } else {
        format!("{}...{}", &hex[..10], &hex[hex.len() - 8..])
    }
}

/// Format the current local wall-clock time (e.g. `2026-11-27 21:08:12 CST`),
/// falling back to a UTC unix timestamp if `date` is unavailable.
pub fn current_local_timestamp() -> String {
    if let Ok(output) = std::process::Command::new("date")
        .arg("+%Y-%m-%d %H:%M:%S %Z")
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !text.is_empty() {
            return text;
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}
