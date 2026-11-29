//! Safe external removable disk discovery, validation, unmount, and eject.
//!
//! Internal system disks, APFS containers, virtual disk images, read-only media,
//! partition slices, and system mount points are rejected unconditionally at
//! both discovery time and immediately prior to any physical write.

use crate::model::{DiskInfo, PartitionInfo};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
#[cfg(target_os = "macos")]
use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

/// Normalize and strictly validate a macOS whole-disk identifier.
///
/// Accepts `"disk4"`, `"/dev/disk4"`, or `"/dev/rdisk4"` and returns `"disk4"`.
/// Rejects `disk0`, partition slices (`disk4s1`), and any non-digit suffix.
pub fn normalize_macos_disk_id(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("/dev/rdisk")
        .or_else(|| trimmed.strip_prefix("/dev/disk"))
        .or_else(|| trimmed.strip_prefix("rdisk"))
        .or_else(|| trimmed.strip_prefix("disk"))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid disk identifier `{trimmed}`: expected a whole external disk such as `disk4` or `/dev/disk4`"
            )
        })?;

    if stripped.is_empty() || !stripped.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "invalid disk identifier `{trimmed}`: must reference a whole disk (e.g. `disk4`), not a partition or path"
        );
    }

    let number: u32 = stripped
        .parse()
        .with_context(|| format!("invalid disk number in `{trimmed}`"))?;
    if number == 0 {
        bail!(
            "refusing to target `disk0`: primary internal system disk is unconditionally blocked"
        );
    }

    Ok(format!("disk{number}"))
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct MacOsDiskList {
    #[serde(rename = "WholeDisks", default)]
    whole_disks: Vec<String>,
    #[serde(rename = "AllDisksAndPartitions", default)]
    all_disks_and_partitions: Vec<MacOsDiskEntry>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct MacOsDiskEntry {
    #[serde(rename = "DeviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "Partitions", default)]
    partitions: Vec<MacOsPartitionEntry>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct MacOsPartitionEntry {
    #[serde(rename = "DeviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "VolumeName", default)]
    volume_name: Option<String>,
    #[serde(rename = "Content", default)]
    content: Option<String>,
    #[serde(rename = "MountPoint", default)]
    mount_point: Option<String>,
    #[serde(rename = "Size", default)]
    size: u64,
}

#[derive(Debug, Deserialize)]
struct MacOsDiskInfo {
    #[serde(rename = "DeviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "DeviceNode", default)]
    device_node: Option<String>,
    #[serde(rename = "IORegistryEntryName", default)]
    io_registry_entry_name: Option<String>,
    #[serde(rename = "MediaName", default)]
    media_name: Option<String>,
    #[serde(rename = "BusProtocol", default)]
    bus_protocol: Option<String>,
    #[serde(rename = "TotalSize", default)]
    total_size: u64,
    #[serde(rename = "Size", default)]
    size: u64,
    #[serde(rename = "DeviceBlockSize", default)]
    device_block_size: u64,
    #[serde(rename = "WholeDisk", default)]
    whole_disk: bool,
    #[serde(rename = "Internal", default)]
    internal: bool,
    #[serde(rename = "OSInternalMedia", default)]
    os_internal_media: bool,
    #[serde(rename = "SystemImage", default)]
    system_image: bool,
    #[serde(rename = "VirtualOrPhysical", default)]
    virtual_or_physical: Option<String>,
    #[serde(rename = "RemovableMediaOrExternalDevice", default)]
    removable_media_or_external_device: bool,
    #[serde(rename = "RemovableMedia", default)]
    removable_media: bool,
    #[serde(rename = "Removable", default)]
    removable: bool,
    #[serde(rename = "Ejectable", default)]
    ejectable: bool,
    #[serde(rename = "Writable", default)]
    writable: bool,
    #[serde(rename = "WritableMedia", default)]
    writable_media: bool,
    #[serde(rename = "Content", default)]
    content: Option<String>,
}

fn is_protected_mount_point(mount: &str) -> bool {
    let m = mount.trim();
    if m.is_empty() {
        return false;
    }
    m == "/"
        || m == "/System"
        || m.starts_with("/System/")
        || m == "/Users"
        || m.starts_with("/Users/")
        || m == "/Applications"
        || m.starts_with("/Applications/")
        || m == "/Library"
        || m.starts_with("/Library/")
        || m == "/private"
        || m.starts_with("/private/")
}

fn validate_macos_disk_info_json(
    json_str: &str,
    partitions: Vec<PartitionInfo>,
) -> Result<DiskInfo> {
    let info: MacOsDiskInfo =
        serde_json::from_str(json_str).context("failed to parse `diskutil info` JSON")?;

    let device_id = normalize_macos_disk_id(&info.device_identifier)?;

    if !info.whole_disk {
        bail!("refusing `{device_id}`: target is not a whole disk");
    }
    if info.internal || info.os_internal_media || info.system_image {
        bail!(
            "refusing `{device_id}`: internal or OS system media is strictly blocked by SBM Manager"
        );
    }
    match info.virtual_or_physical.as_deref() {
        Some("Physical") => {}
        other => {
            bail!(
                "refusing `{device_id}`: expected physical drive, found `{}`",
                other.unwrap_or("unknown")
            );
        }
    }
    if !info.writable || !info.writable_media {
        bail!("refusing `{device_id}`: disk is read-only");
    }

    let bus = info
        .bus_protocol
        .clone()
        .unwrap_or_else(|| "External".to_string());
    let is_removable_or_external = info.removable_media_or_external_device
        || info.removable_media
        || info.removable
        || info.ejectable
        || bus.eq_ignore_ascii_case("USB");
    if !is_removable_or_external {
        bail!("refusing `{device_id}`: drive is neither removable nor external USB media");
    }

    for part in &partitions {
        if let Some(mp) = part.mount_point.as_deref()
            && is_protected_mount_point(mp)
        {
            bail!(
                "refusing `{device_id}`: partition `{}` is mounted at protected system path `{mp}`",
                part.device_id
            );
        }
    }

    let size_bytes = if info.total_size > 0 {
        info.total_size
    } else {
        info.size
    };
    if size_bytes == 0 {
        bail!("refusing `{device_id}`: reported capacity is 0 bytes");
    }

    let block_size = if info.device_block_size >= 512 {
        info.device_block_size
    } else {
        512
    };

    let media_name = info
        .media_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "External Drive".to_string());
    let display_name = info
        .io_registry_entry_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| media_name.clone());
    let device_node = info
        .device_node
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("/dev/{device_id}"));
    let raw_node = format!("/dev/r{device_id}");

    Ok(DiskInfo {
        device_id,
        device_node,
        raw_node,
        display_name,
        media_name,
        bus_protocol: bus,
        usb_link_speed_bps: None,
        size_bytes,
        block_size,
        removable: info.removable || info.removable_media,
        external: !info.internal,
        ejectable: info.ejectable,
        writable: info.writable && info.writable_media,
        partition_scheme: info.content.filter(|s| !s.trim().is_empty()),
        partitions,
    })
}

#[cfg(target_os = "macos")]
fn plist_bytes_to_json(plist_bytes: &[u8]) -> Result<String> {
    let mut child = Command::new("plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run macOS `plutil`")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(plist_bytes)
            .context("failed to write plist to `plutil`")?;
    }

    let out = child
        .wait_with_output()
        .context("failed waiting for `plutil`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`plutil` failed: {}", stderr.trim());
    }
    String::from_utf8(out.stdout).context("`plutil` emitted non-UTF-8 JSON")
}

#[cfg(target_os = "macos")]
fn run_diskutil_plist(args: &[&str]) -> Result<String> {
    let out = Command::new("diskutil")
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `diskutil {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "`diskutil {}` failed: {}{}",
            args.join(" "),
            stderr.trim(),
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                ""
            }
        );
    }
    plist_bytes_to_json(&out.stdout)
}

#[cfg(target_os = "macos")]
type PartitionMap = HashMap<String, Vec<PartitionInfo>>;

#[cfg(target_os = "macos")]
fn fetch_macos_partition_map() -> Result<(Vec<String>, PartitionMap)> {
    let json = run_diskutil_plist(&["list", "-plist", "external", "physical"])?;
    let parsed: MacOsDiskList =
        serde_json::from_str(&json).context("failed to parse `diskutil list` JSON")?;

    let mut part_map: HashMap<String, Vec<PartitionInfo>> = HashMap::new();
    for entry in parsed.all_disks_and_partitions {
        let parts = entry
            .partitions
            .into_iter()
            .map(|p| PartitionInfo {
                device_id: p.device_identifier,
                volume_name: p.volume_name.filter(|s| !s.trim().is_empty()),
                content: p.content.filter(|s| !s.trim().is_empty()),
                mount_point: p.mount_point.filter(|s| !s.trim().is_empty()),
                size_bytes: p.size,
            })
            .collect();
        part_map.insert(entry.device_identifier, parts);
    }

    Ok((parsed.whole_disks, part_map))
}

#[cfg(target_os = "macos")]
#[derive(Deserialize)]
struct UsbRegistryNode {
    #[serde(rename = "USBSpeed")]
    speed: Option<u64>,
    #[serde(rename = "BSD Name")]
    disk_id: Option<String>,
    #[serde(rename = "IORegistryEntryChildren", default)]
    children: Vec<Self>,
}

#[cfg(target_os = "macos")]
impl UsbRegistryNode {
    fn collect_disk_speeds(&self, parent_bps: Option<u64>, speeds: &mut HashMap<String, u64>) {
        // USBSpeed follows kIOUSBHostConnectionSpeed from IOUSBHostFamilyDefinitions.h.
        let link_bps = match self.speed {
            Some(1) => Some(12_000_000),
            Some(2) => Some(1_500_000),
            Some(3) => Some(480_000_000),
            Some(4) => Some(5_000_000_000),
            Some(5) => Some(10_000_000_000),
            Some(6) => Some(20_000_000_000),
            Some(_) => None,
            None => parent_bps,
        };
        if let (Some(disk_id), Some(bps)) = (&self.disk_id, link_bps) {
            speeds.insert(disk_id.clone(), bps);
        }
        for child in &self.children {
            child.collect_disk_speeds(link_bps, speeds);
        }
    }
}

#[cfg(target_os = "macos")]
fn usb_disk_speeds() -> HashMap<String, u64> {
    let mut speeds = HashMap::new();
    // Traverse the I/O service tree so each link is associated with its own BSD disk ID.
    if let Ok(out) = Command::new("/usr/sbin/ioreg")
        .args(["-a", "-l", "-r", "-c", "IOUSBHostDevice"])
        .output()
        && out.status.success()
        && let Ok(devices) = plist::from_bytes::<Vec<UsbRegistryNode>>(&out.stdout)
    {
        for device in devices {
            device.collect_disk_speeds(None, &mut speeds);
        }
    }
    speeds
}

/// Enumerate all safe, external, physical removable drives on this host.
pub fn list_removable_disks() -> Result<Vec<DiskInfo>> {
    #[cfg(target_os = "macos")]
    {
        let (whole_disks, mut part_map) = fetch_macos_partition_map()?;
        let speeds = usb_disk_speeds();
        let mut results = Vec::new();
        for disk_id in whole_disks {
            let Ok(normalized) = normalize_macos_disk_id(&disk_id) else {
                continue;
            };
            let dev_path = format!("/dev/{normalized}");
            let Ok(info_json) = run_diskutil_plist(&["info", "-plist", &dev_path]) else {
                continue;
            };
            let parts = part_map.remove(&normalized).unwrap_or_default();
            if let Ok(mut disk) = validate_macos_disk_info_json(&info_json, parts) {
                disk.usb_link_speed_bps = speeds.get(&disk.device_id).copied();
                results.push(disk);
            }
        }
        results.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        Ok(results)
    }

    #[cfg(not(target_os = "macos"))]
    {
        bail!(
            "physical USB disk discovery is currently implemented for macOS; Linux (`udisks2`/sysfs) and Windows backends are next in the SBM Manager roadmap"
        )
    }
}

/// Inspect a specific disk identifier and strictly verify every physical safety invariant.
pub fn inspect_and_validate_target(disk_arg: &str) -> Result<DiskInfo> {
    #[cfg(target_os = "macos")]
    {
        let normalized = normalize_macos_disk_id(disk_arg)?;
        let (_, mut part_map) = fetch_macos_partition_map()?;
        let dev_path = format!("/dev/{normalized}");
        let info_json = run_diskutil_plist(&["info", "-plist", &dev_path])?;
        let parts = part_map.remove(&normalized).unwrap_or_default();
        let mut disk = validate_macos_disk_info_json(&info_json, parts)?;
        if disk.bus_protocol.eq_ignore_ascii_case("USB") {
            disk.usb_link_speed_bps = usb_disk_speeds().get(&disk.device_id).copied();
        }
        Ok(disk)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = disk_arg;
        bail!(
            "physical USB flashing is currently implemented for macOS; use `--target-file` on non-macOS hosts"
        )
    }
}

/// Unmount all mounted partitions on a validated external disk prior to raw writing.
pub fn unmount_disk(disk: &DiskInfo) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let normalized = normalize_macos_disk_id(&disk.device_id)?;
        let dev_path = format!("/dev/{normalized}");
        let out = Command::new("diskutil")
            .args(["unmountDisk", "force", &dev_path])
            .output()
            .with_context(|| format!("failed to run `diskutil unmountDisk force {dev_path}`"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            bail!(
                "failed to unmount `{dev_path}`: {} {}",
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = disk;
        bail!("disk unmount is currently implemented for macOS")
    }
}

/// Safely eject a validated external disk after flashing and read-back verification.
pub fn eject_disk(disk: &DiskInfo) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let normalized = normalize_macos_disk_id(&disk.device_id)?;
        let dev_path = format!("/dev/{normalized}");
        let out = Command::new("diskutil")
            .args(["eject", &dev_path])
            .output()
            .with_context(|| format!("failed to run `diskutil eject {dev_path}`"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            bail!(
                "failed to eject `{dev_path}`: {} {}",
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = disk;
        bail!("disk eject is currently implemented for macOS")
    }
}

/// Mount Partition 1 (the FAT32 EFI System Partition) on a freshly flashed USB drive
/// so SBM Manager can write `EFI/SBM/bundle.json` and verified hardware logos.
pub fn mount_esp_partition(disk: &DiskInfo) -> Result<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let normalized = normalize_macos_disk_id(&disk.device_id)?;
        let esp_slice = format!("/dev/{normalized}s1");

        // Give macOS a moment to probe the freshly written GPT table after raw flashing.
        let mut last_err = String::new();
        for attempt in 0..8 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(350));
            }
            let _ = Command::new("diskutil")
                .args(["list", &format!("/dev/{normalized}")])
                .output();
            let out = Command::new("diskutil")
                .args(["mount", &esp_slice])
                .output()
                .with_context(|| format!("failed to run `diskutil mount {esp_slice}`"))?;
            if out.status.success() {
                let info_json = run_diskutil_plist(&["info", "-plist", &esp_slice])?;
                let val: serde_json::Value = serde_json::from_str(&info_json)?;
                if let Some(mp) = val.get("MountPoint").and_then(|v| v.as_str())
                    && !mp.trim().is_empty()
                {
                    return Ok(std::path::PathBuf::from(mp));
                }
            } else {
                last_err = format!(
                    "{} {}",
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        bail!("failed to mount ESP `{esp_slice}` after flashing: {last_err}")
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = disk;
        bail!("ESP partition mount is currently implemented for macOS")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_USB_JSON: &str = r#"{
        "DeviceIdentifier": "disk4",
        "DeviceNode": "/dev/disk4",
        "IORegistryEntryName": "Samsung Flash Drive Media",
        "MediaName": "Flash Drive",
        "BusProtocol": "USB",
        "TotalSize": 32080200192,
        "DeviceBlockSize": 512,
        "WholeDisk": true,
        "Internal": false,
        "OSInternalMedia": false,
        "SystemImage": false,
        "VirtualOrPhysical": "Physical",
        "RemovableMediaOrExternalDevice": true,
        "RemovableMedia": true,
        "Removable": true,
        "Ejectable": true,
        "Writable": true,
        "WritableMedia": true,
        "Content": "GUID_partition_scheme"
    }"#;

    #[cfg(target_os = "macos")]
    #[test]
    fn uses_each_disks_own_negotiated_usb_speed() {
        let registry = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
  <key>USBSpeed</key><integer>4</integer>
  <key>IORegistryEntryChildren</key><array>
    <dict><key>USBSpeed</key><integer>1</integer>
      <key>BinaryProperty</key><data>AAE=</data>
      <key>IORegistryEntryChildren</key><array>
        <dict><key>BSD Name</key><string>disk4</string></dict>
      </array>
    </dict>
    <dict><key>USBSpeed</key><integer>3</integer>
      <key>IORegistryEntryChildren</key><array>
        <dict><key>BSD Name</key><string>disk5</string></dict>
      </array>
    </dict>
    <dict><key>USBSpeed</key><integer>7</integer>
      <key>IORegistryEntryChildren</key><array>
        <dict><key>BSD Name</key><string>disk6</string></dict>
      </array>
    </dict>
  </array>
</dict></array></plist>"#;
        let devices: Vec<UsbRegistryNode> = plist::from_bytes(registry).expect("registry plist");
        let mut speeds = HashMap::new();
        for device in devices {
            device.collect_disk_speeds(None, &mut speeds);
        }
        assert_eq!(speeds.get("disk4"), Some(&12_000_000));
        assert_eq!(speeds.get("disk5"), Some(&480_000_000));
        assert!(!speeds.contains_key("disk6"));
    }

    #[test]
    fn normalizes_valid_disk_ids_and_blocks_disk0_or_slices() {
        assert_eq!(
            normalize_macos_disk_id("disk4").ok().as_deref(),
            Some("disk4")
        );
        assert_eq!(
            normalize_macos_disk_id("/dev/disk4").ok().as_deref(),
            Some("disk4")
        );
        assert_eq!(
            normalize_macos_disk_id("/dev/rdisk12").ok().as_deref(),
            Some("disk12")
        );

        assert!(normalize_macos_disk_id("disk0").is_err());
        assert!(normalize_macos_disk_id("/dev/disk0").is_err());
        assert!(normalize_macos_disk_id("disk4s1").is_err());
        assert!(normalize_macos_disk_id("disk4; rm -rf /").is_err());
        assert!(normalize_macos_disk_id("../disk4").is_err());
    }

    #[test]
    fn accepts_valid_external_physical_usb_drive() {
        let parts = vec![PartitionInfo {
            device_id: "disk4s1".to_string(),
            volume_name: Some("ESD-ISO".to_string()),
            content: Some("Microsoft Basic Data".to_string()),
            mount_point: Some("/Volumes/ESD-ISO".to_string()),
            size_bytes: 32_079_134_720,
        }];
        let disk = validate_macos_disk_info_json(VALID_USB_JSON, parts)
            .expect("valid external USB should pass");
        assert_eq!(disk.device_id, "disk4");
        assert_eq!(disk.raw_node, "/dev/rdisk4");
        assert_eq!(disk.display_name, "Samsung Flash Drive Media");
        assert_eq!(
            disk.current_contents_summary(),
            "ESD-ISO (Microsoft Basic Data)"
        );
    }

    #[test]
    fn rejects_internal_virtual_readonly_and_system_mounted_disks() {
        let internal = VALID_USB_JSON.replace("\"Internal\": false", "\"Internal\": true");
        assert!(validate_macos_disk_info_json(&internal, vec![]).is_err());

        let virtual_img = VALID_USB_JSON.replace("\"Physical\"", "\"Virtual\"");
        assert!(validate_macos_disk_info_json(&virtual_img, vec![]).is_err());

        let readonly =
            VALID_USB_JSON.replace("\"WritableMedia\": true", "\"WritableMedia\": false");
        assert!(validate_macos_disk_info_json(&readonly, vec![]).is_err());

        let system_mount = vec![PartitionInfo {
            device_id: "disk4s1".to_string(),
            volume_name: Some("Macintosh HD".to_string()),
            content: Some("APFS".to_string()),
            mount_point: Some("/System/Volumes/Data".to_string()),
            size_bytes: 500_000_000_000,
        }];
        assert!(validate_macos_disk_info_json(VALID_USB_JSON, system_mount).is_err());
    }
}
