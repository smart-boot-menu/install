//! Modular bundle catalog (UI presets, profiles, recovery tools, hardware logos,
//! Wi-Fi auto-connect, opt-in headless SSH/OTA remote provisioning) and verified
//! ESP overlay writer (`EFI/SBM/bundle.json`, `EFI/SBM/logos/`,
//! `EFI/SBM/cache/logos/*.qoi`, `EFI/SBM/ui/custom.efi`, `EFI/SBM/wifi.json`,
//! `EFI/SBM/remote.json`).

use crate::remote::{RemoteProvisionSpec, RemoteProvisionSummary, write_remote_config_to_esp};
use crate::wifi::{WifiProvisionSpec, write_wifi_config_to_esp};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Selectable UEFI boot-menu UI preset descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiPresetOption {
    pub id: String,
    pub label: String,
    pub description: String,
    pub is_custom: bool,
}

/// ADR-012 installation/execution profile preset descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileOption {
    pub id: String,
    pub label: String,
    pub description: String,
    pub milestone: String,
    pub available_now: bool,
}

/// Recovery tool or optional `systemd-sysext` module descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOption {
    pub id: String,
    pub label: String,
    pub description: String,
    pub category: String,
    pub approx_size_mib: u32,
    pub required: bool,
    pub default_selected: bool,
    pub included_in_base_0_0_1: bool,
    pub milestone: String,
}

/// Real CPU/GPU AVIF badge discovered from `hardware-logos/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoOption {
    pub id: String,
    pub category: String,
    pub vendor: String,
    pub label: String,
    pub relative_path: String,
    pub source_path: PathBuf,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub sha256: String,
    pub alpha: bool,
    pub priority: u32,
}

/// Full catalog returned by `sbm-manager-cli list-bundle-catalog --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleCatalog {
    pub logos_root: Option<PathBuf>,
    pub ui_presets: Vec<UiPresetOption>,
    pub profiles: Vec<ProfileOption>,
    pub tools: Vec<ToolOption>,
    pub logos: Vec<LogoOption>,
    pub themes: Vec<String>,
    pub cache_policies: Vec<String>,
}

/// Declarative user selection saved to `EFI/SBM/bundle.json` and passed to `sbm-manager-cli flash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSelection {
    #[serde(default = "default_ui_preset")]
    pub ui: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_ui_efi: Option<PathBuf>,
    pub profile: String,
    pub tools: Vec<String>,
    pub logos: Vec<String>,
    pub default_theme: String,
    /// Opt-in colored surfaces and accent for the UEFI menu and Recovery Linux.
    #[serde(default)]
    pub color_tint: bool,
    pub cache_policy: String,
    /// `"cloud"` (default, 10s cloud check -> fallback OS) or `"local"` (bypass cloud, local timer).
    #[serde(default = "default_boot_mode")]
    pub boot_mode: String,
    #[serde(default = "default_cloud_timeout")]
    pub cloud_timeout_seconds: u16,
    #[serde(default = "default_local_timeout")]
    pub local_timeout_seconds: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logos_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<WifiProvisionSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteProvisionSpec>,
}

fn default_ui_preset() -> String {
    "hardware-compact".to_string()
}

fn default_boot_mode() -> String {
    "cloud".to_string()
}

fn default_cloud_timeout() -> u16 {
    10
}

fn default_local_timeout() -> u16 {
    5
}

impl Default for BundleSelection {
    fn default() -> Self {
        Self {
            ui: default_ui_preset(),
            custom_ui_efi: None,
            profile: "offline-full".to_string(),
            tools: vec![
                "sbm-core-base".to_string(),
                "gparted".to_string(),
                "storage-diagnostics".to_string(),
            ],
            logos: Vec::new(),
            default_theme: "dark".to_string(),
            color_tint: false,
            cache_policy: "usb-only".to_string(),
            boot_mode: default_boot_mode(),
            cloud_timeout_seconds: default_cloud_timeout(),
            local_timeout_seconds: default_local_timeout(),
            logos_root: None,
            wifi: None,
            remote: None,
        }
    }
}

/// Summary of what was actually written to the USB ESP during the `Bundling` stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleAppliedSummary {
    pub ui: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_ui_relpath: Option<String>,
    pub profile: String,
    pub tools_selected: Vec<String>,
    pub logos_bundled: Vec<String>,
    pub qoi_logos_cached: usize,
    pub logo_bytes_written: u64,
    pub bundle_manifest_relpath: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteProvisionSummary>,
}

#[derive(Debug, Deserialize)]
struct RawLogosIndex {
    schema_version: Option<String>,
    format: Option<String>,
    #[serde(default)]
    encoding: serde_json::Value,
    #[serde(default)]
    logos: Vec<RawLogoEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RawLogoEntry {
    id: String,
    category: String,
    vendor: String,
    label: String,
    path: String,
    width: u32,
    height: u32,
    bytes: u64,
    sha256: String,
    alpha: bool,
    priority: u32,
    #[serde(rename = "match", default)]
    matcher: serde_json::Value,
}

fn default_logos_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(env_dir) = std::env::var("SBM_HARDWARE_LOGOS_DIR")
        && !env_dir.trim().is_empty()
    {
        roots.push(PathBuf::from(env_dir));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join("hardware-logos"));
        roots.push(cwd.join("../hardware-logos"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(workspace_root) = exe
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .and_then(Path::parent)
    {
        roots.push(workspace_root.join("hardware-logos"));
    }
    roots
}

/// Locate the `hardware-logos` repository directory containing `index.json`.
pub fn resolve_logos_root(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit
        && dir.join("index.json").is_file()
    {
        return fs::canonicalize(dir)
            .ok()
            .or_else(|| Some(dir.to_path_buf()));
    }
    for root in default_logos_roots() {
        if root.join("index.json").is_file() {
            return fs::canonicalize(&root).ok().or(Some(root));
        }
    }
    None
}

/// Load the complete modular bundle catalog, including UI presets and `hardware-logos/index.json`.
pub fn discover_bundle_catalog(explicit_logos_dir: Option<&Path>) -> BundleCatalog {
    let logos_root = resolve_logos_root(explicit_logos_dir);
    let logos = logos_root
        .as_deref()
        .and_then(|root| load_logos_from_root(root).ok())
        .unwrap_or_default();

    let ui_presets = vec![
        UiPresetOption {
            id: "hardware-compact".to_string(),
            label: "Hardware Dashboard (Compact)".to_string(),
            description: "Latest Bento hardware dashboard with QR tile, CPU/GPU badges, 4-slot drive view, and live `v`/`l` hotkeys."
                .to_string(),
            is_custom: false,
        },
        UiPresetOption {
            id: "hardware-detailed".to_string(),
            label: "Hardware Dashboard (Detailed)".to_string(),
            description: "Bento dashboard expanded with full per-drive partition maps, filesystem details, and LBA layout."
                .to_string(),
            is_custom: false,
        },
        UiPresetOption {
            id: "schematic".to_string(),
            label: "Schematic Blueprint".to_string(),
            description: "Technical hardware schematic layout connecting CPU, memory, firmware, and storage buses."
                .to_string(),
            is_custom: false,
        },
        UiPresetOption {
            id: "storage".to_string(),
            label: "Storage Inspector".to_string(),
            description: "Partition-first storage inspector layout built for multi-disk and recovery diagnostics."
                .to_string(),
            is_custom: false,
        },
        UiPresetOption {
            id: "classic".to_string(),
            label: "Classic Menu".to_string(),
            description: "Minimal card-grid boot picker with Atkinson typography.".to_string(),
            is_custom: false,
        },
        UiPresetOption {
            id: "custom".to_string(),
            label: "Custom UEFI UI (.efi)".to_string(),
            description: "Developer mode: bundle your own UEFI `.efi` frontend at `EFI/SBM/ui/custom.efi` (falls back cleanly if absent)."
                .to_string(),
            is_custom: true,
        },
    ];

    let profiles = vec![
        ProfileOption {
            id: "offline-full".to_string(),
            label: "Offline Full Recovery".to_string(),
            description: "Complete offline UEFI boot manager + verified dm-verity EROFS recovery OS + GParted."
                .to_string(),
            milestone: "0.0.1".to_string(),
            available_now: true,
        },
        ProfileOption {
            id: "efi-only".to_string(),
            label: "Minimal EFI Only (< 1 MiB)".to_string(),
            description: "Lightweight UEFI boot picker only; independently upgradeable without reinstalling."
                .to_string(),
            milestone: "0.0.2".to_string(),
            available_now: false,
        },
        ProfileOption {
            id: "modular-custom".to_string(),
            label: "Modular Custom (sysext)".to_string(),
            description: "Compact base image (< 500 MiB) + signed systemd-sysext capability extensions."
                .to_string(),
            milestone: "0.0.3".to_string(),
            available_now: false,
        },
        ProfileOption {
            id: "ram-only".to_string(),
            label: "RAM-Only Forensic Mode".to_string(),
            description: "Runs completely from RAM with zero persistent disk writes; never touches target SSDs."
                .to_string(),
            milestone: "0.1".to_string(),
            available_now: false,
        },
        ProfileOption {
            id: "net-ondemand".to_string(),
            label: "On-Demand Network Recovery".to_string(),
            description: "Minimal bootstrap that fetches and authenticates Recovery Linux over Ethernet or Wi-Fi."
                .to_string(),
            milestone: "0.1".to_string(),
            available_now: false,
        },
        ProfileOption {
            id: "cached-usb".to_string(),
            label: "Cached USB Recovery".to_string(),
            description: "Stores verified Recovery Linux and selected extensions strictly in USB cache storage."
                .to_string(),
            milestone: "0.1".to_string(),
            available_now: false,
        },
    ];

    let tools = vec![
        ToolOption {
            id: "sbm-core-base".to_string(),
            label: "Recovery Linux Shell & Daemon".to_string(),
            description: "Required management GUI (Iced), privileged storage daemon, and boot target handoff."
                .to_string(),
            category: "Base Recovery".to_string(),
            approx_size_mib: 185,
            required: true,
            default_selected: true,
            included_in_base_0_0_1: true,
            milestone: "0.0.1".to_string(),
        },
        ToolOption {
            id: "gparted".to_string(),
            label: "GParted Partition Manager".to_string(),
            description: "Graphical partition editor with SBM backing-device write protection."
                .to_string(),
            category: "Base Recovery".to_string(),
            approx_size_mib: 42,
            required: false,
            default_selected: true,
            included_in_base_0_0_1: true,
            milestone: "0.0.1".to_string(),
        },
        ToolOption {
            id: "storage-diagnostics".to_string(),
            label: "Storage & Boot Diagnostics".to_string(),
            description: "lsblk, blkid, fsck, dmsetup, and efibootmgr inspection utilities."
                .to_string(),
            category: "Base Recovery".to_string(),
            approx_size_mib: 18,
            required: false,
            default_selected: true,
            included_in_base_0_0_1: true,
            milestone: "0.0.1".to_string(),
        },
        ToolOption {
            id: "ntfs-btrfs-resize".to_string(),
            label: "Guided NTFS / Btrfs / ext4 Resizer".to_string(),
            description: "Allowlisted safe shrinking & expansion tooling (ntfsresize, btrfs-progs, e2fsprogs)."
                .to_string(),
            category: "Optional sysext Modules".to_string(),
            approx_size_mib: 14,
            required: false,
            default_selected: false,
            included_in_base_0_0_1: false,
            milestone: "0.0.3".to_string(),
        },
        ToolOption {
            id: "smart-nvme-health".to_string(),
            label: "SMART & NVMe Health Suite".to_string(),
            description: "Drive diagnostics and wear-level telemetry (smartmontools, nvme-cli)."
                .to_string(),
            category: "Optional sysext Modules".to_string(),
            approx_size_mib: 8,
            required: false,
            default_selected: false,
            included_in_base_0_0_1: false,
            milestone: "0.0.3".to_string(),
        },
        ToolOption {
            id: "data-rescue".to_string(),
            label: "Data Rescue & Partition Recovery".to_string(),
            description: "Block-level rescue and deleted partition recovery (ddrescue, testdisk)."
                .to_string(),
            category: "Optional sysext Modules".to_string(),
            approx_size_mib: 12,
            required: false,
            default_selected: false,
            included_in_base_0_0_1: false,
            milestone: "0.0.3".to_string(),
        },
        ToolOption {
            id: "network-wifi-recovery".to_string(),
            label: "Wi-Fi & Network Recovery Stack".to_string(),
            description: "iwd + curated Wi-Fi firmware + TLS CA bundle for on-demand network repair."
                .to_string(),
            category: "Optional sysext Modules".to_string(),
            approx_size_mib: 68,
            required: false,
            default_selected: false,
            included_in_base_0_0_1: false,
            milestone: "0.1".to_string(),
        },
        ToolOption {
            id: "ephemeral-remote-repair".to_string(),
            label: "Ephemeral Remote Repair Session".to_string(),
            description: "Opt-in, encrypted, single-session revocable remote repair grant (never permanent)."
                .to_string(),
            category: "Optional sysext Modules".to_string(),
            approx_size_mib: 6,
            required: false,
            default_selected: false,
            included_in_base_0_0_1: false,
            milestone: "0.1".to_string(),
        },
    ];

    BundleCatalog {
        logos_root,
        ui_presets,
        profiles,
        tools,
        logos,
        themes: vec![
            "dark".to_string(),
            "light".to_string(),
            "high-contrast-dark".to_string(),
            "high-contrast-light".to_string(),
        ],
        cache_policies: vec!["usb-only".to_string(), "ram-only".to_string()],
    }
}

fn load_logos_from_root(root: &Path) -> Result<Vec<LogoOption>> {
    let idx_path = root.join("index.json");
    let text = fs::read_to_string(&idx_path)
        .with_context(|| format!("cannot read `{}`", idx_path.display()))?;
    let parsed: RawLogosIndex = serde_json::from_str(&text)
        .with_context(|| format!("invalid JSON in `{}`", idx_path.display()))?;

    let mut out = Vec::new();
    for entry in parsed.logos {
        let src = root.join(&entry.path);
        if src.is_file() {
            out.push(LogoOption {
                id: entry.id,
                category: entry.category,
                vendor: entry.vendor,
                label: entry.label,
                relative_path: entry.path,
                source_path: src,
                width: entry.width,
                height: entry.height,
                bytes: entry.bytes,
                sha256: entry.sha256,
                alpha: entry.alpha,
                priority: entry.priority,
            });
        }
    }
    out.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    Ok(out)
}

/// Write `EFI/SBM/bundle.json`, verified AVIF + QOI-cached hardware logos,
/// optional custom UI `.efi`, optional `EFI/SBM/wifi.json`, and optional
/// `EFI/SBM/remote.json` into a mounted ESP root directory.
pub fn apply_bundle_to_esp_root(
    esp_root: &Path,
    selection: &BundleSelection,
) -> Result<BundleAppliedSummary> {
    let sbm_dir = esp_root.join("EFI").join("SBM");
    fs::create_dir_all(&sbm_dir)
        .with_context(|| format!("cannot create `{}` on ESP", sbm_dir.display()))?;

    let mut bundled_ids = Vec::new();
    let mut bundled_entries: Vec<RawLogoEntry> = Vec::new();
    let mut logo_bytes_written: u64 = 0;
    let mut qoi_logos_cached: usize = 0;

    if !selection.logos.is_empty() {
        let logos_root = resolve_logos_root(selection.logos_root.as_deref()).ok_or_else(|| {
            anyhow::anyhow!(
                "hardware-logos catalog requested (`{}`) but `hardware-logos/index.json` could not be found",
                selection.logos.join(", ")
            )
        })?;
        let raw_idx_path = logos_root.join("index.json");
        let raw_idx: RawLogosIndex = serde_json::from_str(
            &fs::read_to_string(&raw_idx_path)
                .with_context(|| format!("cannot read `{}`", raw_idx_path.display()))?,
        )
        .with_context(|| format!("invalid JSON in `{}`", raw_idx_path.display()))?;

        let want: BTreeSet<&str> = selection.logos.iter().map(String::as_str).collect();
        let logos_dest = sbm_dir.join("logos");
        let qoi_cache_dest = sbm_dir.join("cache").join("logos");
        fs::create_dir_all(&logos_dest)?;
        fs::create_dir_all(&qoi_cache_dest)?;

        for entry in &raw_idx.logos {
            if !want.contains(entry.id.as_str()) {
                continue;
            }
            let src_file = logos_root.join(&entry.path);
            let bytes = fs::read(&src_file)
                .with_context(|| format!("cannot read logo `{}`", src_file.display()))?;
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
                bail!(
                    "hardware logo `{}` SHA-256 mismatch: expected `{}`, got `{actual_sha}`",
                    entry.id,
                    entry.sha256
                );
            }
            let dest_file = logos_dest.join(&entry.path);
            if let Some(parent) = dest_file.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = fs::File::create(&dest_file)
                .with_context(|| format!("cannot write `{}`", dest_file.display()))?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            logo_bytes_written += bytes.len() as u64;

            // Also transcode AVIF -> QOI into `EFI/SBM/cache/logos/<id>.qoi` so
            // the UEFI Hardware Dashboard renders real CPU/GPU logos natively!
            if let Ok(qoi_bytes) = transcode_logo_to_qoi(&src_file) {
                let qoi_path = qoi_cache_dest.join(format!("{}.qoi", entry.id));
                if let Ok(mut qf) = fs::File::create(&qoi_path)
                    && qf.write_all(&qoi_bytes).is_ok()
                {
                    let _ = qf.sync_all();
                    logo_bytes_written += qoi_bytes.len() as u64;
                    qoi_logos_cached += 1;
                }
            }

            bundled_ids.push(entry.id.clone());
            bundled_entries.push(entry.clone());
        }

        let filtered_index = serde_json::json!({
            "schema_version": raw_idx.schema_version.unwrap_or_else(|| "1.0".to_string()),
            "format": raw_idx.format.unwrap_or_else(|| "avif".to_string()),
            "encoding": raw_idx.encoding,
            "logos": bundled_entries,
        });
        let idx_dest = logos_dest.join("index.json");
        let mut f = fs::File::create(&idx_dest)?;
        f.write_all(serde_json::to_string_pretty(&filtered_index)?.as_bytes())?;
        f.sync_all()?;
    }

    // Optional developer custom UEFI UI (.efi)
    let mut custom_ui_efi_field: Option<String> = None;
    let mut custom_ui_relpath: Option<String> = None;
    if let Some(src_efi) = selection.custom_ui_efi.as_deref()
        && !src_efi.as_os_str().is_empty()
    {
        let efi_bytes = fs::read(src_efi)
            .with_context(|| format!("cannot read custom UI EFI `{}`", src_efi.display()))?;
        if efi_bytes.len() < 0x100 || &efi_bytes[0..2] != b"MZ" {
            bail!(
                "custom UI `{}` is not a valid PE/COFF UEFI binary (missing MZ header)",
                src_efi.display()
            );
        }
        let ui_dir = sbm_dir.join("ui");
        fs::create_dir_all(&ui_dir)?;
        let dest = ui_dir.join("custom.efi");
        let mut ef = fs::File::create(&dest)?;
        ef.write_all(&efi_bytes)?;
        ef.sync_all()?;
        custom_ui_efi_field = Some(r"\EFI\SBM\ui\custom.efi".to_string());
        custom_ui_relpath = Some("EFI/SBM/ui/custom.efi".to_string());
    }

    // Optional Wi-Fi auto-connect provisioning
    let wifi_ssid = if let Some(wifi) = selection.wifi.as_ref() {
        write_wifi_config_to_esp(esp_root, wifi)?;
        Some(wifi.ssid.trim().to_string())
    } else {
        None
    };

    // Optional headless SSH + LAN OTA remote provisioning
    let remote_summary = if let Some(remote) = selection.remote.as_ref() {
        Some(write_remote_config_to_esp(
            esp_root,
            remote,
            wifi_ssid.as_deref(),
        )?)
    } else {
        None
    };

    let ui_id = if selection.ui.trim().is_empty() {
        default_ui_preset()
    } else {
        selection.ui.trim().to_string()
    };

    let mut manifest = serde_json::json!({
        "schema_version": "1.1",
        "generated_by": format!("sbm-manager-cli {} ({})", crate::SBM_VERSION, crate::SBM_SOURCE_VERSION),
        "ui": ui_id,
        "profile": selection.profile,
        "tools": selection.tools,
        "hardware_logos": bundled_ids,
        "qoi_logos_cached": qoi_logos_cached,
        "default_theme": selection.default_theme,
        "color_tint": selection.color_tint,
        "cache_policy": selection.cache_policy,
        "boot_mode": if selection.boot_mode.trim().is_empty() { default_boot_mode() } else { selection.boot_mode.trim().to_string() },
        "cloud_timeout_seconds": selection.cloud_timeout_seconds,
        "local_timeout_seconds": selection.local_timeout_seconds,
    });
    if let Some(custom) = custom_ui_efi_field {
        manifest["custom_ui_efi"] = serde_json::Value::String(custom);
    }

    let manifest_path = sbm_dir.join("bundle.json");
    let mut mf = fs::File::create(&manifest_path)
        .with_context(|| format!("cannot write `{}`", manifest_path.display()))?;
    mf.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;
    mf.sync_all()?;

    Ok(BundleAppliedSummary {
        ui: ui_id,
        custom_ui_relpath,
        profile: selection.profile.clone(),
        tools_selected: selection.tools.clone(),
        logos_bundled: bundled_ids,
        qoi_logos_cached,
        logo_bytes_written,
        bundle_manifest_relpath: "EFI/SBM/bundle.json".to_string(),
        wifi_ssid,
        remote: remote_summary,
    })
}

/// Convert an AVIF/PNG/BMP logo file into QOI bytes for UEFI `sbm-gfx` (`LogoImage::from_qoi`).
fn transcode_logo_to_qoi(src: &Path) -> Result<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        let tmp_bmp = std::env::temp_dir().join(format!(
            "sbm-logo-{}-{}.bmp",
            std::process::id(),
            src.file_stem().and_then(|s| s.to_str()).unwrap_or("badge")
        ));
        let status = std::process::Command::new("/usr/bin/sips")
            .args(["-s", "format", "bmp"])
            .arg(src)
            .arg("--out")
            .arg(&tmp_bmp)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .context("failed to run macOS sips for QOI logo transcode")?;
        if !status.success() {
            let _ = fs::remove_file(&tmp_bmp);
            bail!("sips failed to decode `{}`", src.display());
        }
        let bmp_bytes = fs::read(&tmp_bmp);
        let _ = fs::remove_file(&tmp_bmp);
        let bmp = bmp_bytes?;
        encode_qoi_from_bmp(&bmp)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = src;
        bail!("QOI logo transcoding currently uses macOS sips")
    }
}

/// Pure-Rust zero-dependency 24-bit / 32-bit uncompressed BMP -> QOI encoder.
pub fn encode_qoi_from_bmp(bmp: &[u8]) -> Result<Vec<u8>> {
    if bmp.len() < 54 || &bmp[0..2] != b"BM" {
        bail!("not a BMP file");
    }
    let pixel_offset = u32::from_le_bytes([bmp[10], bmp[11], bmp[12], bmp[13]]) as usize;
    let width = i32::from_le_bytes([bmp[18], bmp[19], bmp[20], bmp[21]]);
    let raw_height = i32::from_le_bytes([bmp[22], bmp[23], bmp[24], bmp[25]]);
    let bpp = u16::from_le_bytes([bmp[28], bmp[29]]);
    let compression = u32::from_le_bytes([bmp[30], bmp[31], bmp[32], bmp[33]]);
    if width <= 0
        || raw_height == 0
        || (bpp != 24 && bpp != 32)
        || (compression != 0 && compression != 3)
    {
        bail!("unsupported BMP format ({width}x{raw_height}, {bpp}bpp, comp={compression})");
    }
    let w = width as usize;
    let h = raw_height.unsigned_abs() as usize;
    let top_down = raw_height < 0;
    let channels: u8 = if bpp == 32 { 4 } else { 3 };
    let bpp_bytes = (bpp / 8) as usize;
    let row_stride = (w * bpp_bytes).div_ceil(4) * 4;
    if pixel_offset + row_stride * h > bmp.len() {
        bail!("truncated BMP pixel data");
    }

    let mut pixels = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let row = &bmp[pixel_offset + src_y * row_stride..pixel_offset + (src_y + 1) * row_stride];
        for x in 0..w {
            let p = x * bpp_bytes;
            let b = row[p];
            let g = row[p + 1];
            let r = row[p + 2];
            let a = if bpp == 32 { row[p + 3] } else { 255 };
            pixels.push([r, g, b, a]);
        }
    }

    Ok(encode_qoi_rgba(w as u32, h as u32, channels, &pixels))
}

/// Encode RGBA pixels into the QOI image format (`qoif`).
pub fn encode_qoi_rgba(width: u32, height: u32, channels: u8, pixels: &[[u8; 4]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + pixels.len() * 2 + 8);
    out.extend_from_slice(b"qoif");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.push(channels);
    out.push(0); // sRGB with linear alpha

    let mut index = [[0u8; 4]; 64];
    let mut prev = [0u8, 0u8, 0u8, 255u8];
    let mut run: u8 = 0;

    for (i, &px) in pixels.iter().enumerate() {
        if px == prev {
            run += 1;
            if run == 62 || i + 1 == pixels.len() {
                out.push(0xc0 | (run - 1));
                run = 0;
            }
            continue;
        }
        if run > 0 {
            out.push(0xc0 | (run - 1));
            run = 0;
        }
        let hash = ((px[0] as usize) * 3
            + (px[1] as usize) * 5
            + (px[2] as usize) * 7
            + (px[3] as usize) * 11)
            & 63;
        if index[hash] == px {
            out.push(hash as u8);
        } else {
            index[hash] = px;
            if px[3] == prev[3] {
                out.push(0xfe);
                out.push(px[0]);
                out.push(px[1]);
                out.push(px[2]);
            } else {
                out.push(0xff);
                out.push(px[0]);
                out.push(px[1]);
                out.push(px[2]);
                out.push(px[3]);
            }
        }
        prev = px;
    }

    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn bundles_verified_hardware_logos_and_manifest_to_esp_root() {
        let logos_dir = TempDir::new().expect("logos dir");
        fs::create_dir_all(logos_dir.path().join("cpu")).expect("cpu dir");
        let fake_avif = b"fake-avif-logo-bytes-1234";
        let sha = hex::encode(Sha256::digest(fake_avif));
        fs::write(logos_dir.path().join("cpu/test-cpu.avif"), fake_avif).expect("write avif");

        let index = serde_json::json!({
            "schema_version": "1.0",
            "format": "avif",
            "encoding": { "max_edge_px": 128 },
            "logos": [{
                "id": "test-cpu",
                "category": "cpu",
                "vendor": "amd",
                "label": "Test CPU",
                "path": "cpu/test-cpu.avif",
                "width": 128,
                "height": 113,
                "bytes": fake_avif.len(),
                "sha256": sha,
                "alpha": false,
                "priority": 300,
                "match": { "all_of": ["test"] }
            }]
        });
        fs::write(logos_dir.path().join("index.json"), index.to_string()).expect("index");

        let catalog = discover_bundle_catalog(Some(logos_dir.path()));
        assert_eq!(catalog.logos.len(), 1);
        assert!(
            catalog
                .ui_presets
                .iter()
                .any(|u| u.id == "hardware-compact")
        );

        let esp_root = TempDir::new().expect("esp");
        let sel = BundleSelection {
            ui: "hardware-detailed".to_string(),
            custom_ui_efi: None,
            profile: "offline-full".to_string(),
            tools: vec!["sbm-core-base".to_string(), "gparted".to_string()],
            logos: vec!["test-cpu".to_string()],
            default_theme: "dark".to_string(),
            color_tint: false,
            cache_policy: "usb-only".to_string(),
            boot_mode: "cloud".to_string(),
            cloud_timeout_seconds: 10,
            local_timeout_seconds: 5,
            logos_root: Some(logos_dir.path().to_path_buf()),
            wifi: Some(WifiProvisionSpec {
                ssid: "TestNet".to_string(),
                passphrase: "password123".to_string(),
                hidden: false,
            }),
            remote: None,
        };

        let summary = apply_bundle_to_esp_root(esp_root.path(), &sel).expect("apply bundle");
        assert_eq!(summary.ui, "hardware-detailed");
        assert_eq!(summary.logos_bundled, vec!["test-cpu"]);
        assert_eq!(summary.wifi_ssid.as_deref(), Some("TestNet"));
        assert!(esp_root.path().join("EFI/SBM/bundle.json").is_file());
        assert!(esp_root.path().join("EFI/SBM/wifi.json").is_file());
        let bundle_txt =
            fs::read_to_string(esp_root.path().join("EFI/SBM/bundle.json")).expect("read");
        assert!(bundle_txt.contains("\"ui\": \"hardware-detailed\""));
        assert!(bundle_txt.contains("\"color_tint\": false"));
    }

    #[test]
    fn encodes_valid_qoi_header_and_end_marker() {
        let qoi = encode_qoi_rgba(
            2,
            2,
            3,
            &[
                [10, 20, 30, 255],
                [10, 20, 30, 255],
                [40, 50, 60, 255],
                [10, 20, 30, 255],
            ],
        );
        assert_eq!(&qoi[0..4], b"qoif");
        assert_eq!(&qoi[4..8], &2u32.to_be_bytes());
        assert_eq!(&qoi[8..12], &2u32.to_be_bytes());
        assert_eq!(&qoi[qoi.len() - 8..], &[0, 0, 0, 0, 0, 0, 0, 1]);
    }
}
