mod components;
mod maintenance;
mod ota;
mod resize;
mod source_image;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use sbm_media::{core_input, gpt, pe, verity};
use sbm_protocol::{RecoveryManifest, format_uuid_v4};
use sbm_types::{
    ComponentId, CpuArch, DiskBus, DiskIdentity, KeyScope, StorageOp, StorageOperationPlan,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::placement::{ALIGN, Placement};

const RUN: &str = "/run/sbm";
const USB: &str = "/efi";
const MENU: &str = "EFI/sbm/sbm-x86_64.efi";
const LOADER: &str = "\\EFI\\sbm\\sbm-x86_64.efi";
const SLOT: &str = "EFI/sbm/recovery/slot-a/sbm-core-x86_64.efi";
const MANIFEST: &str = "EFI/sbm/recovery/manifest.json";
const RECEIPT: &str = "EFI/sbm/install-receipt.json";
const REMOTE: &str = "EFI/sbm/remote.json";
const WIFI: &str = "EFI/sbm/wifi.json";
const SSH_HOST_KEY: &str = "EFI/sbm/ssh_host_ed25519_key";
const MIB: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Inspect,
    StageOta {
        image: PathBuf,
        sha256: String,
    },
    FullOta {
        operation: String,
        sha256: String,
        #[serde(default)]
        bitlocker_ack: bool,
    },
    PrepareResize {
        disk_id: String,
        partuuid: gpt::Guid,
        mib: u64,
        download: bool,
    },
    PrepareMaintenance {
        disk_id: String,
        operation: maintenance::Operation,
    },
    Prepare {
        disk_id: String,
        profile: Profile,
        esp: Option<gpt::Guid>,
        #[serde(default)]
        new_esp: bool,
        placement: Option<Placement>,
        expected_partition_table_sha256: Option<String>,
        #[serde(default)]
        carry_dev_components: bool,
    },
    Apply {
        plan_id: String,
        bitlocker_ack: bool,
        #[serde(default)]
        backup_ack: bool,
        #[serde(default)]
        dev_components_ack: bool,
    },
}

struct InstallOptions {
    esp: Option<gpt::Guid>,
    new_esp: bool,
    placement: Option<Placement>,
    expected_partition_table_sha256: Option<String>,
    carry_dev_components: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Profile {
    Full,
    UefiOnly,
}

#[derive(Clone, Serialize)]
struct Disk {
    path: String,
    identity: DiskIdentity,
    children: Vec<Device>,
}

#[derive(Clone, Serialize)]
struct Device {
    path: String,
    guid: String,
    filesystem: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Plan {
    #[serde(default)]
    release_version: String,
    storage: StorageOperationPlan,
    profile: Profile,
    esp: gpt::GptPartition,
    created: Vec<gpt::GptPartition>,
    boot_order: Vec<String>,
    boot_number: String,
    bitlocker: bool,
    artifacts: Vec<(String, String)>,
    roothash: Option<String>,
    source_data_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_image: Option<source_image::Root>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    carryover_files: Vec<components::CarryoverFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dev_components: Vec<String>,
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().trim().to_owned()
}

fn command(bin: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("Start {bin}"))?;
    ensure!(
        output.status.success(),
        "{bin} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Name the running step. The Recovery Linux UI shows it while it waits for
/// this process.
fn progress(step: &str) {
    let path = Path::new(RUN).join("install-progress");
    let temp = path.with_extension("tmp");
    if fs::write(&temp, step).is_ok() {
        let _ = fs::rename(temp, path);
    }
}

fn sync_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().context("Missing parent directory")?)?.sync_all()?;
    Ok(())
}

fn disk_inventory() -> Result<(Vec<Disk>, bool)> {
    let raw: Value = serde_json::from_str(&command(
        "lsblk",
        &[
            "--json",
            "--tree",
            "-b",
            "-o",
            "PATH,TYPE,SIZE,MODEL,SERIAL,WWN,PTUUID,FSTYPE,PARTUUID,RO,RM,TRAN,LOG-SEC,HOTPLUG",
        ],
    )?)?;
    let disks = raw["blockdevices"]
        .as_array()
        .context("Missing block device inventory")?;
    let mut bitlocker = false;
    let mut output = Vec::new();
    for d in disks {
        let children: Vec<_> = d["children"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| Device {
                path: text(p, "path"),
                guid: text(p, "partuuid"),
                filesystem: text(p, "fstype"),
            })
            .collect();
        bitlocker |= children.iter().any(|p| {
            let fs = p.filesystem.to_ascii_lowercase();
            fs == "bitlk" || fs == "bitlocker"
        });
        let bus = match d["tran"].as_str() {
            Some("nvme") => DiskBus::Nvme,
            Some("sata" | "ata") => DiskBus::Sata,
            Some("usb") => DiskBus::Usb,
            _ => continue,
        };
        if text(d, "type") != "disk" {
            continue;
        }
        let guid = text(d, "ptuuid").to_ascii_lowercase();
        let path = text(d, "path");
        let mut wwn = text(d, "wwn");
        if wwn.is_empty()
            && let Ok(sys) = device_sysfs(&path)
        {
            for candidate in ["wwid", "device/wwid"] {
                if let Ok(raw) = fs::read_to_string(sys.join(candidate))
                    && ["eui.", "naa."]
                        .iter()
                        .any(|prefix| raw.starts_with(prefix))
                {
                    wwn = raw.trim().to_owned();
                    break;
                }
            }
        }
        let serial = text(d, "serial");
        let serial_hash = (!serial.is_empty()).then(|| digest(serial.as_bytes()));
        let wwn = (!wwn.is_empty()).then_some(wwn);
        let stable_id = sbm_plan::discover::stable_id_for(
            wwn.as_deref(),
            None,
            Some(&guid),
            serial_hash.as_deref(),
        )
        .context("Missing disk identity")?;
        let identity = DiskIdentity {
            stable_id,
            gpt_disk_guid: Some(guid),
            wwn_or_eui64: wwn,
            serial_hash,
            model: text(d, "model"),
            size_bytes: d["size"].as_u64().context("Missing disk size")?,
            logical_sector_size: u32::try_from(
                d["log-sec"].as_u64().context("Missing sector size")?,
            )?,
            bus,
            removable: d["rm"].as_bool() == Some(true) || d["hotplug"].as_bool() == Some(true),
            read_only: d["ro"].as_bool().context("Missing disk read-only state")?,
        };
        output.push(Disk {
            path,
            identity,
            children,
        });
    }
    Ok((output, bitlocker))
}

fn device_sysfs(path: &str) -> Result<PathBuf> {
    let file = Path::new(path);
    ensure!(
        file.parent() == Some(Path::new("/dev"))
            && file.symlink_metadata()?.file_type().is_block_device(),
        "Invalid block device"
    );
    Ok(Path::new("/sys/class/block")
        .join(file.file_name().context("Invalid block device name")?)
        .canonicalize()?)
}

fn gpt(disk: &Disk) -> Result<gpt::Gpt> {
    let _ = device_sysfs(&disk.path)?;
    let table = gpt::read_gpt_strict(
        &File::open(&disk.path)?,
        disk.identity.size_bytes,
        &disk.path,
    )?;
    ensure!(
        table.mbr == gpt::MbrKind::Protective,
        "Unsupported protective MBR"
    );
    ensure!(
        table.sector_size == u64::from(disk.identity.logical_sector_size)
            && disk
                .identity
                .gpt_disk_guid
                .as_deref()
                .is_some_and(|id| table.disk_guid.to_string().eq_ignore_ascii_case(id)),
        "Disk identity changed"
    );
    Ok(table)
}

fn usb_source(disks: &[Disk]) -> Result<&Disk> {
    let source = fs::read_to_string(format!("{RUN}/root-source"))?;
    let sys = device_sysfs(source.trim())?;
    ensure!(
        sys.join("partition").exists(),
        "Boot from a verified Recovery Linux USB"
    );
    let usb = disks
        .iter()
        .find(|disk| {
            disk.identity.bus == DiskBus::Usb
                && device_sysfs(&disk.path)
                    .is_ok_and(|parent| Some(parent.as_path()) == sys.parent())
        })
        .context("Boot from a verified Recovery Linux USB")?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let matched = usb.children.iter().any(|p| {
        device_sysfs(&p.path)
            .and_then(|dev| Ok(fs::read_to_string(dev.join("dev"))?))
            .is_ok_and(|dev| {
                mounts.lines().any(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    fields.get(2) == Some(&dev.trim())
                        && fields.get(4) == Some(&USB)
                        && line
                            .split_once(" - ")
                            .is_some_and(|(_, suffix)| suffix.starts_with("vfat "))
                })
            })
    });
    ensure!(
        matched && Path::new("/dev/mapper/sbm-root").exists(),
        "Verified USB ESP is unavailable"
    );
    Ok(usb)
}

// Only the verified boot USB may have a GPT sized to the flashed image.
fn usb_source_gpt(disk: &Disk) -> Result<gpt::Gpt> {
    if let Ok(table) = gpt(disk) {
        return Ok(table);
    }
    ensure!(disk.identity.bus == DiskBus::Usb, "Expected the boot USB");
    let _ = device_sysfs(&disk.path)?;
    let device = File::open(&disk.path)?;
    let physical_size = disk.identity.size_bytes;
    let physical = gpt::read_gpt(&device, physical_size, &disk.path)?;
    let image_size = physical
        .alternate_lba
        .checked_add(1)
        .and_then(|lba| lba.checked_mul(512))
        .context("Invalid flashed image GPT size")?;
    ensure!(
        image_size < physical_size
            && physical.sector_size == 512
            && physical_size.is_multiple_of(512),
        "Invalid boot USB GPT geometry"
    );
    let original = gpt::read_gpt_strict(&device, image_size, &disk.path)?;
    ensure!(
        original.entry_count == gpt::ENTRY_COUNT
            && disk.identity.logical_sector_size == 512
            && original
                .disk_guid
                .to_string()
                .eq_ignore_ascii_case(disk.identity.gpt_disk_guid.as_deref().unwrap_or_default())
            && (original.first_usable_lba, original.last_usable_lba)
                == gpt::usable_range(original.total_sectors),
        "Boot USB does not match the expected flashed image GPT geometry"
    );
    // Bytes past the verified image are irrelevant to a read-only source. OTA
    // separately checks the physical tail before it expands the USB's GPT.
    Ok(original)
}

fn eligible(disk: &Disk, table: &gpt::Gpt) -> Result<()> {
    ensure!(
        matches!(disk.identity.bus, DiskBus::Nvme | DiskBus::Sata)
            && !disk.identity.removable
            && !disk.identity.read_only,
        "Target must be a writable internal NVMe or SATA disk"
    );
    ensure!(
        disk.identity.wwn_or_eui64.is_some() || disk.identity.serial_hash.is_some(),
        "Target needs a hardware serial or WWN"
    );
    ensure!(
        !table.partitions.iter().any(|p| [
            gpt::types::apple_apfs(),
            gpt::types::apple_boot(),
            gpt::types::apple_hfs()
        ]
        .contains(&p.type_guid))
            && !disk
                .children
                .iter()
                .any(|p| p.filesystem.eq_ignore_ascii_case("apfs")),
        "Apple system disk is protected"
    );
    Ok(())
}

fn check_idle(disk: &Disk) -> Result<()> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let swaps = fs::read_to_string("/proc/swaps")?;
    for path in
        std::iter::once(disk.path.as_str()).chain(disk.children.iter().map(|p| p.path.as_str()))
    {
        let sys = device_sysfs(path)?;
        let dev = fs::read_to_string(sys.join("dev"))?;
        ensure!(
            !mounts
                .lines()
                .any(|line| line.split_whitespace().nth(2) == Some(dev.trim()))
                && !swaps
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(path))
                && fs::read_dir(sys.join("holders"))?.next().is_none(),
            "{path} is in use"
        );
    }
    ensure!(
        !fs::read_dir("/proc")?.flatten().any(|entry| {
            fs::read_to_string(entry.path().join("comm")).is_ok_and(|name| {
                matches!(name.trim(), "gpartedbin" | "udisksd" | "parted" | "gdisk")
            })
        }),
        "Close partitioning tools and stop automounting first"
    );
    Ok(())
}

fn partition_path(disk: &Disk, part: &gpt::GptPartition) -> Result<String> {
    let guid = part.unique_guid.to_string();
    let mut matches = disk
        .children
        .iter()
        .filter(|p| p.guid.eq_ignore_ascii_case(&guid));
    let child = matches.next().context("Partition device not ready")?;
    ensure!(matches.next().is_none(), "Duplicate PARTUUID {guid}");
    let sys = device_sysfs(&child.path)?;
    ensure!(
        sys.parent() == Some(device_sysfs(&disk.path)?.as_path())
            && fs::read_to_string(sys.join("partition"))?
                .trim()
                .parse::<u32>()?
                == part.number
            && fs::read_to_string(sys.join("start"))?
                .trim()
                .parse::<u64>()?
                == part.first_lba
            && fs::read_to_string(sys.join("size"))?
                .trim()
                .parse::<u64>()?
                == part.sectors(),
        "Partition kernel geometry differs from GPT"
    );
    Ok(child.path.clone())
}

fn with_esp<T>(dev: &str, writable: bool, task: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let device = fs::read_to_string(device_sysfs(dev)?.join("dev"))?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        if fields.nth(2) != Some(device.trim()) {
            continue;
        }
        let mount = fields.nth(1).context("Invalid ESP mountpoint")?;
        let flags = fields.next().context("Missing ESP mount options")?;
        ensure!(
            matches!(mount, "/efi" | "/boot")
                && line
                    .split_once(" - ")
                    .is_some_and(|(_, tail)| tail.starts_with("vfat "))
                && (!writable || flags.split(',').any(|flag| flag == "rw")),
            "ESP is already mounted at {mount} with incompatible settings"
        );
        return task(Path::new(mount));
    }
    let mount = tempfile::tempdir_in(RUN)?;
    let path = mount.path().to_str().context("Invalid mount path")?;
    let options = if writable {
        "rw,nodev,nosuid,noexec"
    } else {
        "ro,nodev,nosuid,noexec"
    };
    command("mount", &["-t", "vfat", "-o", options, dev, path])?;
    let result = task(mount.path());
    let unmount = command("umount", &[path]);
    if unmount.is_err() {
        let _ = mount.keep();
    }
    unmount?;
    result
}

fn esp_free(root: &Path) -> Result<u64> {
    let stats = rustix::fs::statvfs(root)?;
    stats
        .f_bavail
        .checked_mul(stats.f_frsize)
        .context("Invalid ESP capacity")
}

fn runtime_lock(name: &str) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(Path::new(RUN).join(name))?;
    file.try_lock()
        .with_context(|| format!("Another operation is using {name}"))?;
    Ok(file)
}

fn esp_inspect(disk: &Disk, part: &gpt::GptPartition) -> Result<Value> {
    let report = sbm_plan::esp_scan::inspect(&File::open(&disk.path)?, part.offset(), part.size())?;
    let dev = partition_path(disk, part)?;
    with_esp(&dev, false, |root| {
        Ok(
            json!({"partuuid": part.unique_guid, "available_bytes": esp_free(root)?,
            "loaders": report.loaders, "sbm_present": root.join("EFI/sbm").try_exists()?, "installed": root.join(RECEIPT).is_file()}),
        )
    })
}

fn firmware() -> Result<(Vec<String>, Vec<String>)> {
    let raw = command("efibootmgr", &["-v"])?;
    let order = raw
        .lines()
        .find_map(|line| line.strip_prefix("BootOrder:"))
        .context("Firmware BootOrder is missing")?;
    let ids: Vec<_> = raw
        .lines()
        .filter_map(|line| {
            let id = line.strip_prefix("Boot")?.get(..4)?;
            id.bytes()
                .all(|b| b.is_ascii_hexdigit())
                .then(|| id.to_ascii_uppercase())
        })
        .collect();
    let order: Vec<_> = order
        .trim()
        .split(',')
        .map(str::to_ascii_uppercase)
        .collect();
    ensure!(
        order.iter().all(|id| ids.contains(id)),
        "BootOrder contains an unknown firmware entry"
    );
    Ok((order, ids))
}

fn secure_boot_off() -> Result<()> {
    let data =
        fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            .context("Could not determine firmware Secure Boot state")?;
    ensure!(
        data.get(4) == Some(&0),
        "This installer requires Secure Boot to be off"
    );
    Ok(())
}

fn random_uuid() -> Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format_uuid_v4(bytes))
}

#[derive(Clone, Serialize, Deserialize)]
struct BootFiles {
    release_version: String,
    roothash: Option<String>,
    data_bytes: u64,
    root_filesystem: Option<String>,
    artifacts: Vec<(String, String)>,
    source_image: Option<source_image::Root>,
    #[serde(default)]
    loader_scope: Option<KeyScope>,
}

const FALLBACK_MENU: &str = "EFI/BOOT/BOOTX64.EFI";

fn source_loader(root: &Path) -> &'static str {
    if root.join(ota::ACTIVE_RECEIPT).is_file() || root.join(RECEIPT).is_file() {
        MENU
    } else {
        FALLBACK_MENU
    }
}

fn boot_files(stage: &Path, usb: &Disk, profile: Profile) -> Result<BootFiles> {
    let root = Path::new(USB);
    let media: sbm_media::metadata::MediaDescription =
        serde_json::from_slice(&fs::read(root.join("EFI/sbm/media.json"))?)?;
    ensure!(
        media.architectures.iter().any(|arch| arch == "x86_64")
            && !media.components.iter().any(|c| c.fixture),
        "Verified x86_64 USB media is required"
    );
    let copied = |name: &str| -> Result<Vec<u8>> {
        let entry = media
            .files
            .iter()
            .find(|file| file.path.eq_ignore_ascii_case(name))
            .with_context(|| format!("{name} is missing from the USB media inventory"))?;
        ensure!(entry.size <= 192 * MIB, "Source file is too large");
        let source = if name == FALLBACK_MENU {
            root.join(source_loader(root))
        } else {
            root.join(&entry.path)
        };
        let bytes = components::read_bounded(&source, entry.size as usize)?
            .with_context(|| format!("Missing source file {name}"))?;
        ensure!(
            bytes.len() as u64 == entry.size && digest(&bytes) == entry.sha256,
            "{name} does not match the USB media inventory. Use a verified full image as the install source."
        );
        Ok(bytes)
    };
    let (menu, loader_scope) = match copied(FALLBACK_MENU) {
        Ok(bytes) => (bytes, None),
        Err(inventory_error) => {
            let (bytes, scope) = components::verified_loader(root, source_loader(root))
                .with_context(|| {
                    format!(
                        "The boot loader failed media inventory verification: {inventory_error:#}"
                    )
                })?;
            (bytes, Some(scope))
        }
    };
    let _ = pe::require_efi_app(&menu, CpuArch::X86_64, "Smart Boot Menu")?;
    sync_write(&stage.join("menu.efi"), &menu)?;
    let mut files = vec![(MENU.into(), digest(&menu))];
    if profile == Profile::UefiOnly {
        return Ok(BootFiles {
            release_version: media.release_version,
            roothash: None,
            data_bytes: 0,
            root_filesystem: None,
            artifacts: files,
            source_image: None,
            loader_scope,
        });
    }

    let mut uki = copied(SLOT)?;
    let info = pe::inspect_uki(&uki, CpuArch::X86_64, "Recovery Linux")?;
    ensure!(
        !info.signed,
        "Regenerating local verity metadata requires an unsigned UKI"
    );
    let (old_data, old_hash) =
        verity::partuuids_from_roothash(&info.roothash).context("Invalid recovery root hash")?;
    let table = usb_source_gpt(usb)?;
    let root_part = table
        .partitions
        .iter()
        .find(|part| {
            part.unique_guid == old_data && part.type_guid == core_input::root_type(CpuArch::X86_64)
        })
        .context("Source root partition is missing")?;
    let hash_part = table
        .partitions
        .iter()
        .find(|part| {
            part.unique_guid == old_hash
                && part.type_guid == core_input::verity_type(CpuArch::X86_64)
        })
        .context("Source verity partition is missing")?;
    let data = partition_path(usb, root_part)?;
    let hash = partition_path(usb, hash_part)?;
    ensure!(
        fs::read_to_string(format!("{RUN}/root-source"))?.trim() == data,
        "UKI and running verity root differ"
    );
    let mut header = [0u8; 512];
    File::open(&hash)?.read_exact(&mut header)?;
    let superblock = verity::parse_superblock(&header, "USB verity")?;
    ensure!(
        u64::from(superblock.data_block_size) == 4096
            && superblock.data_bytes() <= root_part.size(),
        "Unsupported Recovery Linux verity geometry"
    );
    progress("Verifying Recovery Linux on the USB drive");
    command("veritysetup", &["verify", &data, &hash, &info.roothash])?;
    progress("Building integrity data for the internal drive");
    let tree = stage.join("verity.img");
    let tree_path = tree.to_str().context("Invalid staging path")?;
    let blocks = (superblock.data_bytes() / 4096).to_string();
    let formatted = command(
        "veritysetup",
        &[
            "format",
            "--data-block-size=4096",
            "--hash-block-size=4096",
            "--hash=sha256",
            "--data-blocks",
            &blocks,
            &data,
            tree_path,
        ],
    )?;
    let roothash = formatted
        .lines()
        .find_map(|line| line.strip_prefix("Root hash:").map(str::trim))
        .context("No root hash generated")?;
    ensure!(
        verity::partuuids_from_roothash(roothash).is_some() && roothash != info.roothash,
        "Invalid regenerated root hash"
    );
    let image = pe::parse(&uki, "Recovery Linux")?;
    let cmdline = image
        .section(".cmdline")
        .context("Missing UKI command line")?;
    let offset = cmdline.raw_offset as usize;
    let range = uki
        .get_mut(offset..offset + cmdline.raw_size as usize)
        .context("Invalid UKI command line")?;
    let needle = format!("roothash={}", info.roothash);
    let position = range
        .windows(needle.len())
        .position(|part| part == needle.as_bytes())
        .context("Missing UKI root hash")?
        + "roothash=".len();
    range[position..position + roothash.len()].copy_from_slice(roothash.as_bytes());
    let pe_position =
        u32::from_le_bytes(uki.get(60..64).context("Invalid PE header")?.try_into()?) as usize;
    let checksum_offset = pe_position + 24 + 64;
    let checksum = pe::pe_checksum(&uki, checksum_offset);
    uki.get_mut(checksum_offset..checksum_offset + 4)
        .context("Invalid PE checksum offset")?
        .copy_from_slice(&checksum.to_le_bytes());
    ensure!(
        pe::inspect_uki(&uki, CpuArch::X86_64, "Staged Recovery Linux")?.roothash == roothash,
        "UKI root hash verification failed"
    );
    sync_write(&stage.join("recovery.efi"), &uki)?;
    let mut manifest: RecoveryManifest = serde_json::from_slice(&copied(MANIFEST)?)?;
    ensure!(
        manifest.slots.len() == 1 && manifest.active_slot == "slot-a",
        "Unsupported recovery slot layout"
    );
    let uki_digest = digest(&uki);
    manifest.slots[0].sha256 = uki_digest.clone();
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    sync_write(&stage.join("manifest.json"), &bytes)?;
    File::open(tree)?.sync_all()?;
    files.push((SLOT.into(), uki_digest));
    files.push((MANIFEST.into(), digest(&bytes)));
    Ok(BootFiles {
        release_version: media.release_version,
        roothash: Some(roothash.into()),
        data_bytes: superblock.data_bytes(),
        root_filesystem: usb
            .children
            .iter()
            .find(|part| part.path == data)
            .map(|part| part.filesystem.clone()),
        artifacts: files,
        source_image: None,
        loader_scope,
    })
}

/// Boot files for one profile, staged once per install source.
///
/// Staging a full install reads the whole Recovery Linux root to build a new
/// verity tree, which takes seconds. None of it depends on the target disk or
/// placement, so every preview after the first reuses these files and only
/// recomputes the partition plan.
#[derive(Serialize, Deserialize)]
struct StagedFiles {
    source: String,
    files: BootFiles,
    digests: Vec<(String, String)>,
}

fn stage_cache(profile: Profile) -> PathBuf {
    Path::new(RUN).join(match profile {
        Profile::Full => "install-stage-full",
        Profile::UefiOnly => "install-stage-uefi-only",
    })
}

fn source_key(usb: &Disk) -> Result<String> {
    if source_image::available()? {
        return source_image::key();
    }
    let esp = Path::new(USB);
    let media = fs::read(esp.join("EFI/sbm/media.json"))?;
    let root = fs::read_to_string(format!("{RUN}/root-source"))?;
    let mut component_state = Sha256::new();
    let backing =
        components::read_bounded(&Path::new(RUN).join("backing-disk-identity.json"), 4096)?;
    for (path, cap) in [
        (components::ARCH_LEDGER, sbm_protocol::ARCH_LEDGER_MAX_BYTES),
        (
            components::COMMON_LEDGER,
            sbm_protocol::COMMON_LEDGER_MAX_BYTES,
        ),
        (components::BOOT_SIG, sbm_protocol::MANIFEST_MAX_BYTES),
        (components::DEV_KEYS, sbm_protocol::TRUST_KEYS_MAX_BYTES),
    ] {
        component_state.update(path.as_bytes());
        if let Some(bytes) = components::read_bounded(&esp.join(path), cap)? {
            component_state.update(Sha256::digest(bytes));
        }
    }
    if let Some(bytes) = components::read_bounded(
        &esp.join(format!("{}.new", components::BOOT_SIG)),
        sbm_protocol::MANIFEST_MAX_BYTES,
    )? {
        component_state.update(Sha256::digest(bytes));
    }
    if let Some(backing) = backing {
        component_state.update(Sha256::digest(backing));
    }
    Ok(format!(
        "usb {} {} {} {}",
        usb.identity.stable_id,
        root.trim(),
        digest(&media),
        hex::encode(component_state.finalize()),
    ))
}

fn guid_in_use(disks: &[Disk], id: &gpt::Guid) -> bool {
    let id = id.to_string();
    disks
        .iter()
        .flat_map(|d| &d.children)
        .any(|p| p.guid.eq_ignore_ascii_case(&id))
}

fn staged_boot_files(
    disks: &[Disk],
    usb: &Disk,
    profile: Profile,
) -> Result<(PathBuf, StagedFiles)> {
    let cache = stage_cache(profile);
    let source = source_key(usb)?;
    if let Some(staged) = reusable_stage(&cache, &source, disks) {
        return Ok((cache, staged));
    }
    if cache.try_exists()? {
        fs::remove_dir_all(&cache)?;
    }
    progress("Reading the install files");
    let temp = tempfile::Builder::new()
        .prefix("sbm-stage-")
        .tempdir_in(RUN)?;
    let files = if source_image::available()? {
        source_image::boot_files(temp.path(), profile)?
    } else {
        boot_files(temp.path(), usb, profile)?
    };
    ensure!(
        source_key(usb)? == source,
        "The install source changed while it was being checked. Preview the install again."
    );
    let mut digests = Vec::new();
    for entry in fs::read_dir(temp.path())? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("Invalid staged filename")?;
        digests.push((name.to_owned(), digest(&fs::read(&path)?)));
    }
    let staged = StagedFiles {
        source,
        files,
        digests,
    };
    sync_write(
        &temp.path().join("stage.json"),
        &serde_json::to_vec(&staged)?,
    )?;
    fs::rename(temp.path(), &cache)?;
    Ok((cache, staged))
}

fn reusable_stage(cache: &Path, source: &str, disks: &[Disk]) -> Option<StagedFiles> {
    let staged: StagedFiles =
        serde_json::from_slice(&fs::read(cache.join("stage.json")).ok()?).ok()?;
    if staged.source != source {
        return None;
    }
    // Partition identities derive from the root hash. Once an install (even an
    // interrupted one) uses them, the next install needs a new verity tree.
    if let Some(hash) = &staged.files.roothash {
        let (data, tree) = verity::partuuids_from_roothash(hash)?;
        if guid_in_use(disks, &data) || guid_in_use(disks, &tree) {
            return None;
        }
    }
    staged
        .digests
        .iter()
        .all(|(name, sha256)| {
            fs::read(cache.join(name)).is_ok_and(|bytes| digest(&bytes) == *sha256)
        })
        .then_some(staged)
}

/// A new preview supersedes the earlier ones, so only the newest unapplied
/// plan stays in RAM. Plans claimed by `apply` keep their directory.
fn discard_superseded_plans(current: &str) -> Result<()> {
    for entry in fs::read_dir(RUN)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let superseded = name
            .strip_prefix("install-plan-")
            .is_some_and(|id| id != current && entry.path().join("plan.json").is_file());
        // Only this process creates these, under the install lock, so any
        // left behind belong to an installer that was killed.
        let abandoned = name.starts_with("sbm-install-") || name.starts_with("sbm-stage-");
        if (superseded || abandoned) && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

fn allocate(
    table: &gpt::Gpt,
    needs: &[(u64, gpt::Guid, gpt::Guid, &str, u64)],
    placement: Option<Placement>,
) -> Result<Vec<gpt::GptPartition>> {
    let mut free = table.free_extents();
    if let Some(choice) = placement {
        let required = needs.iter().map(|need| need.0.div_ceil(MIB) * ALIGN).sum();
        free = vec![choice.range(&free, required)?];
    }
    let mut numbers =
        (1..=table.entry_count).filter(|n| table.partitions.iter().all(|p| p.number != *n));
    needs
        .iter()
        .map(|&(bytes, ty, id, name, attributes)| {
            let sectors = bytes.div_ceil(MIB) * ALIGN;
            let (slot, first) = free
                .iter_mut()
                .find_map(|(first, last)| {
                    let aligned = (*first).div_ceil(ALIGN) * ALIGN;
                    (aligned + sectors - 1 <= *last).then_some((first, aligned))
                })
                .context("Insufficient aligned unallocated GPT space. Choose another region or prepare space. Moving or resizing a filesystem can take a long time.")?;
            let end = first + sectors - 1;
            *slot = end + 1;
            Ok(gpt::GptPartition {
                number: numbers.next().context("No free GPT entry")?,
                type_guid: ty,
                unique_guid: id,
                first_lba: first,
                last_lba: end,
                attributes,
                name: name.into(),
            })
        })
        .collect()
}

fn select_disk<'a>(disks: &'a [Disk], id: &str) -> Result<&'a Disk> {
    let mut candidates = disks.iter().filter(|d| d.identity.stable_id == id);
    let disk = candidates.next().context("Target disk is unavailable")?;
    ensure!(candidates.next().is_none(), "Disk identity is ambiguous");
    Ok(disk)
}

fn prepare(
    disks: &[Disk],
    id: &str,
    profile: Profile,
    options: InstallOptions,
    bitlocker: bool,
) -> Result<Value> {
    secure_boot_off()?;
    let usb = usb_source(disks)?;
    let disk = select_disk(disks, id)?;
    let table = gpt(disk)?;
    eligible(disk, &table)?;
    check_idle(disk)?;
    let table_sha256 = table.table_sha256();
    ensure!(
        options.placement.is_none() || options.expected_partition_table_sha256.is_some(),
        "Inspect the drive before selecting a free region"
    );
    ensure!(
        options
            .expected_partition_table_sha256
            .as_ref()
            .is_none_or(|sha| sha == &table_sha256),
        "The disk layout changed. Inspect the drive again."
    );
    ensure!(
        options.esp.is_none() || !options.new_esp,
        "Choose either an existing or a new EFI partition"
    );
    ensure!(!disks.iter().any(|d| d.path != disk.path && d.identity.gpt_disk_guid == disk.identity.gpt_disk_guid), "Duplicate GPT disk GUID");

    let plan_id = random_uuid()?;
    let (cache, staged) = staged_boot_files(disks, usb, profile)?;
    let stage = tempfile::Builder::new()
        .prefix("sbm-install-")
        .tempdir_in(RUN)?;
    for (name, _) in &staged.digests {
        fs::hard_link(cache.join(name), stage.path().join(name))?;
    }
    let BootFiles {
        release_version,
        roothash,
        data_bytes: source_data_bytes,
        root_filesystem,
        mut artifacts,
        source_image,
        loader_scope,
    } = staged.files;
    let mut copy_loader_manifest = loader_scope.is_some();
    if loader_scope == Some(KeyScope::Dev) && !options.carry_dev_components {
        replace_dev_loader(stage.path(), &mut artifacts)?;
        copy_loader_manifest = false;
    }
    let (carryover_files, dev_components) = if source_image::available()? {
        (Vec::new(), Vec::new())
    } else {
        let esp = Path::new(USB);
        let (mut files, dev_components) = components::collect(
            esp,
            source_loader(esp),
            profile,
            options.carry_dev_components,
            None,
        )?;
        if !copy_loader_manifest {
            files.retain(|file| file.path != components::BOOT_SIG);
        } else {
            ensure!(
                files.iter().any(|file| file.path == components::BOOT_SIG),
                "The signed source boot loader changed. Review a new plan."
            );
        }
        let staged = files
            .into_iter()
            .map(|file| file.stage(stage.path()))
            .collect::<Result<Vec<_>>>()?;
        (staged, dev_components)
    };
    if profile == Profile::Full {
        stage_remote_settings(stage.path(), &mut artifacts)?;
    }
    let esp_bytes = artifacts
        .iter()
        .map(|(name, _)| Ok(fs::metadata(stage.path().join(stage_name(name)?))?.len()))
        .sum::<Result<u64>>()?
        + carryover_files.iter().map(|file| file.size).sum::<u64>()
        + MIB;
    let mut existing = None;
    for part in table.by_type(gpt::types::esp()) {
        let Ok(report) = esp_inspect(disk, part) else {
            continue;
        };
        ensure!(
            report["installed"] != true,
            "Smart Boot Menu is already installed on this disk"
        );
        if options.new_esp || options.esp.is_some_and(|id| id != part.unique_guid) {
            continue;
        }
        if existing.is_none()
            && report["sbm_present"] == false
            && report["available_bytes"]
                .as_u64()
                .is_some_and(|free| free >= esp_bytes + 192 * MIB)
        {
            existing = Some(part.clone());
        }
    }
    ensure!(
        options.esp.is_none() || existing.is_some(),
        "Selected ESP is unavailable, already has SBM, or lacks free space"
    );
    let mut needs = Vec::new();
    if existing.is_none() {
        needs.push((
            (256 * MIB).max(esp_bytes + 193 * MIB),
            gpt::types::esp(),
            random_uuid()?.parse().map_err(anyhow::Error::msg)?,
            "SBM ESP",
            0,
        ));
    }
    if let Some(hash) = &roothash {
        let (data, verity_id) =
            verity::partuuids_from_roothash(hash).context("Invalid root hash")?;
        let attrs = gpt::ATTR_READ_ONLY | gpt::ATTR_NO_AUTO;
        needs.push((
            source_data_bytes,
            core_input::root_type(CpuArch::X86_64),
            data,
            "root-x86-64",
            attrs,
        ));
        needs.push((
            fs::metadata(stage.path().join("verity.img"))?.len(),
            core_input::verity_type(CpuArch::X86_64),
            verity_id,
            "root-x86-64-verity",
            attrs,
        ));
    }
    ensure!(
        !needs.iter().any(|need| guid_in_use(disks, &need.2)),
        "Generated PARTUUID already exists"
    );
    let created = allocate(&table, &needs, options.placement)?;
    let esp = existing
        .or_else(|| created.first().cloned())
        .context("Missing target ESP")?;
    let (boot_order, occupied) = firmware()?;
    let boot_number = (0..=u16::MAX)
        .map(|v| format!("{v:04X}"))
        .find(|id| !occupied.contains(id))
        .context("Firmware entry table is full")?;
    let mut summary = vec![
        format!("{} ({})", disk.identity.model, disk.path),
        format!(
            "Install build {release_version} ({profile:?}) in EFI/sbm on ESP {}",
            esp.unique_guid
        ),
        format!("Register Boot{boot_number} and move it first in BootOrder"),
    ];
    let operations = created
        .iter()
        .map(|part| {
            summary.push(format!(
                "Create {} in free sectors {}–{}",
                part.name, part.first_lba, part.last_lba
            ));
            StorageOp::CreatePartition {
                start_lba: part.first_lba,
                end_lba: part.last_lba,
                type_guid: part.type_guid.to_string(),
                label: Some(part.name.clone()),
            }
        })
        .collect();
    let storage = StorageOperationPlan {
        schema_version: "1.0".into(),
        plan_id: plan_id.clone(),
        target_disk: disk.identity.clone(),
        expected_partition_table_sha256: table_sha256,
        operations,
        destructive: false,
        reversible: true,
        touched_protected_classes: vec![],
        dry_run_summary: summary,
    };
    let plan = Plan {
        release_version,
        storage,
        profile,
        esp,
        created,
        boot_order,
        boot_number,
        bitlocker,
        artifacts,
        roothash,
        source_data_bytes,
        source_image,
        carryover_files,
        dev_components,
    };
    sync_write(&stage.path().join("plan.json"), &serde_json::to_vec(&plan)?)?;
    fs::rename(
        stage.path(),
        Path::new(RUN).join(format!("install-plan-{plan_id}")),
    )?;
    if let Err(err) = discard_superseded_plans(&plan_id) {
        eprintln!("Remove superseded install previews: {err:#}");
    }
    let mut report = serde_json::to_value(&plan)?;
    let mut formats = BTreeMap::new();
    for part in &table.partitions {
        let guid = part.unique_guid.to_string();
        if let Some(device) = disk
            .children
            .iter()
            .find(|device| device.guid.eq_ignore_ascii_case(&guid))
        {
            formats.insert(part.number, device.filesystem.as_str());
        }
    }
    for part in &plan.created {
        let format = if part.type_guid == gpt::types::esp() {
            "fat32"
        } else if part.type_guid == core_input::verity_type(CpuArch::X86_64) {
            "dm-verity"
        } else {
            root_filesystem.as_deref().unwrap_or_default()
        };
        formats.insert(part.number, format);
    }
    report["disk_layout"] = json!({
        "first_usable_lba": table.first_usable_lba,
        "last_usable_lba": table.last_usable_lba,
        "partitions": table.partitions,
        "formats": formats,
    });
    Ok(report)
}

fn inspect(disks: &[Disk], bitlocker: bool) -> Value {
    let items: Vec<_> = disks.iter().filter(|d| d.identity.bus != DiskBus::Usb).map(|disk| {
        match gpt(disk) {
            Ok(table) => {
                let esps: Vec<_> = table.by_type(gpt::types::esp()).into_iter().map(|part| esp_inspect(disk, part)
                    .unwrap_or_else(|err| json!({"partuuid": part.unique_guid, "blocked": err.to_string()}))).collect();
                json!({"disk": disk, "partitions": table.partitions, "free_extents": table.free_extents(), "esps": esps,
                    "partition_table_sha256": table.table_sha256(),
                    "blocked": eligible(disk, &table).err().map(|e| e.to_string()), "rollback_available": maintenance::recovery_record(disk).is_ok()})
            }
            Err(err) => json!({"disk": disk, "blocked": err.to_string()}),
        }
    }).collect();
    let allow_dev_components =
        components::Base::read(Path::new("/")).is_ok_and(|base| !base.release.production_trust);
    json!({"disks": items, "bitlocker": bitlocker, "allow_dev_components": allow_dev_components})
}

fn stage_name(name: &str) -> Result<&'static str> {
    match name {
        MENU => Ok("menu.efi"),
        SLOT => Ok("recovery.efi"),
        MANIFEST => Ok("manifest.json"),
        REMOTE => Ok("remote.json"),
        WIFI => Ok("wifi.json"),
        SSH_HOST_KEY => Ok("ssh_host_ed25519_key"),
        _ => bail!("Invalid staged filename"),
    }
}

fn replace_dev_loader(stage: &Path, artifacts: &mut [(String, String)]) -> Result<()> {
    let esp = Path::new(USB);
    let media: sbm_media::metadata::MediaDescription =
        serde_json::from_slice(&fs::read(esp.join("EFI/sbm/media.json"))?)?;
    let inventory = media
        .files
        .iter()
        .find(|file| file.path.eq_ignore_ascii_case(FALLBACK_MENU))
        .context("The source media has no base loader inventory")?;
    let previous = esp.join(format!("{}.prev", source_loader(esp)));
    let message = "The base loader is unavailable. Use a verified full image or explicitly carry the dev-signed loader.";
    let bytes = components::read_bounded(&previous, ComponentId::UefiBoot.max_bytes() as usize)?
        .context(message)?;
    let hash = digest(&bytes);
    ensure!(
        bytes.len() as u64 == inventory.size && hash == inventory.sha256,
        "{message}"
    );
    fs::remove_file(stage.join("menu.efi"))?;
    sync_write(&stage.join("menu.efi"), &bytes)?;
    let (_, expected) = artifacts
        .iter_mut()
        .find(|(path, _)| path == MENU)
        .context("Missing loader in staged artifacts")?;
    *expected = hash;
    Ok(())
}

fn stage_remote_settings(stage: &Path, artifacts: &mut Vec<(String, String)>) -> Result<()> {
    let mut copy = |name, bytes: &[u8]| -> Result<()> {
        sync_write(&stage.join(stage_name(name)?), bytes)?;
        artifacts.push((name.to_owned(), digest(bytes)));
        Ok(())
    };
    let root = Path::new(USB);
    if root.join(WIFI).try_exists()? {
        copy(WIFI, &fs::read(root.join(WIFI))?)?;
    }
    if root.join(REMOTE).try_exists()? {
        let mut remote: Value = serde_json::from_slice(&fs::read(root.join(REMOTE))?)?;
        if remote["lan_enabled"] == true && remote["ssh_enabled"].as_bool().unwrap_or(true) {
            let source_key = root.join(SSH_HOST_KEY);
            let key = if source_key.try_exists()? {
                fs::read(source_key)?
            } else {
                ensure!(
                    remote["ssh_host_key_persistent"] != true,
                    "USB SSH host identity is missing"
                );
                let temp = tempfile::tempdir_in(stage)?;
                let path = temp.path().join("ed25519");
                command(
                    "/usr/bin/ssh-keygen",
                    &[
                        "-q",
                        "-t",
                        "ed25519",
                        "-N",
                        "",
                        "-f",
                        path.to_str().context("Invalid staging path")?,
                    ],
                )?;
                fs::read(path)?
            };
            ensure!(
                key.len() <= 16_384 && key.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"),
                "Invalid SSH host identity"
            );
            copy(SSH_HOST_KEY, &key)?;
            remote["ssh_host_key_persistent"] = Value::Bool(true);
        }
        copy(REMOTE, &serde_json::to_vec_pretty(&remote)?)?;
    }
    Ok(())
}

fn copy_payload(source: impl Read, dest: &str, bytes: u64) -> Result<()> {
    let mut dest = OpenOptions::new().write(true).open(dest)?;
    ensure!(
        io::copy(&mut source.take(bytes), &mut dest)? == bytes,
        "Short recovery payload"
    );
    dest.sync_all()?;
    Ok(())
}

fn apply(
    disks: &[Disk],
    id: &str,
    bitlocker: bool,
    ack: bool,
    backup_ack: bool,
    dev_components_ack: bool,
) -> Result<Value> {
    ensure!(sbm_protocol::is_uuid_v4(id), "Invalid operation ID");
    if resize::prepared(id) {
        return resize::apply(disks, id, backup_ack);
    }
    if Path::new(RUN)
        .join(format!("install-maintenance-{id}.json"))
        .is_file()
    {
        return maintenance::apply(disks, id, bitlocker, ack);
    }
    let _bootnext = runtime_lock("bootnext.lock")?;
    let dir = Path::new(RUN).join(format!("install-plan-{id}"));
    ensure!(
        dir.join("plan.json").is_file(),
        "This install preview is no longer current. Review the new plan."
    );
    let plan: Plan = serde_json::from_slice(&fs::read(dir.join("plan.json"))?)?;
    ensure!(
        plan.dev_components.is_empty() || dev_components_ack,
        "Confirm carrying development-signed components before applying this plan"
    );
    ensure!(
        plan.storage.plan_id == id && plan.bitlocker == bitlocker && (!bitlocker || ack),
        "Confirmation is stale or lacks BitLocker acknowledgement"
    );
    secure_boot_off()?;
    let usb = usb_source(disks)?;
    let mut disk = select_disk(disks, &plan.storage.target_disk.stable_id)?.clone();
    let original = gpt(&disk)?;
    eligible(&disk, &original)?;
    check_idle(&disk)?;
    ensure!(
        disk.identity == plan.storage.target_disk
            && original.table_sha256() == plan.storage.expected_partition_table_sha256,
        "Disk identity or GPT changed; review a new plan"
    );
    let (order, numbers) = firmware()?;
    ensure!(
        order == plan.boot_order && !numbers.contains(&plan.boot_number),
        "Firmware boot configuration changed"
    );
    for (path, hash) in &plan.artifacts {
        ensure!(
            digest(&fs::read(dir.join(stage_name(path)?))?) == *hash,
            "Staged artifact changed"
        );
    }
    for file in &plan.carryover_files {
        file.read_verified(&dir)?;
    }
    ensure!(
        !plan
            .created
            .iter()
            .any(|part| guid_in_use(disks, &part.unique_guid)),
        "A planned PARTUUID is already in use"
    );
    let source = if plan.roothash.is_some() {
        let root = if let Some(image) = &plan.source_image {
            image.open(plan.source_data_bytes)?
        } else {
            let path = fs::read_to_string(format!("{RUN}/root-source"))?;
            ensure!(
                usb.children.iter().any(|child| child.path == path.trim()),
                "Source device changed"
            );
            File::open(path.trim())?
        };
        Some(root)
    } else {
        None
    };

    if !plan.created.contains(&plan.esp) {
        let path = partition_path(&disk, &plan.esp)?;
        with_esp(&path, false, |root| check_target_esp(root, &dir, &plan))?;
    }
    progress("Saving a backup of the partition table to the USB drive");
    let backup = Path::new(USB)
        .join("EFI/sbm/state/install-transactions")
        .join(id);
    fs::create_dir_all(backup.parent().context("Missing backup parent")?)?;
    fs::create_dir(&backup)?;
    let gpt_backup = backup.join("gpt.bin");
    let backup_arg = format!("--backup={}", gpt_backup.display());
    command("sgdisk", &[&backup_arg, &disk.path])?;
    File::open(&gpt_backup)?.sync_all()?;
    sync_write(
        &backup.join("firmware-before.txt"),
        command("efibootmgr", &["-v"])?.as_bytes(),
    )?;
    sync_write(
        &backup.join("plan.json"),
        &serde_json::to_vec_pretty(&plan)?,
    )?;
    File::open(backup.parent().context("Missing backup parent")?)?.sync_all()?;
    fs::rename(dir.join("plan.json"), dir.join("applied-plan.json"))?;
    if plan.roothash.is_some() {
        // This install takes the partition identities derived from the staged
        // root hash; the next preview must stage a new verity tree.
        let _ = fs::remove_dir_all(stage_cache(Profile::Full));
    }

    let result = (|| -> Result<()> {
        if !plan.created.is_empty() {
            let mut args = Vec::new();
            for p in &plan.created {
                args.extend([
                    format!("--new={}:{}:{}", p.number, p.first_lba, p.last_lba),
                    format!("--typecode={}:{}", p.number, p.type_guid),
                    format!("--partition-guid={}:{}", p.number, p.unique_guid),
                    format!("--change-name={}:{}", p.number, p.name),
                ]);
                for bit in [60, 63] {
                    if p.attributes & (1 << bit) != 0 {
                        args.push(format!("--attributes={}:set:{bit}", p.number));
                    }
                }
            }
            args.push(disk.path.clone());
            progress("Creating partitions");
            command(
                "sgdisk",
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
            )?;
            sync_write(&backup.join("gpt-written"), b"")?;
            command("partprobe", &[&disk.path])?;
            let (fresh, _) = disk_inventory()?;
            let refreshed = select_disk(&fresh, &disk.identity.stable_id)?;
            ensure!(
                refreshed.identity == disk.identity,
                "Target changed after GPT creation"
            );
            disk = refreshed.clone();
            let final_gpt = gpt(&disk)?;
            ensure!(
                final_gpt.partitions.len() == original.partitions.len() + plan.created.len()
                    && original
                        .partitions
                        .iter()
                        .chain(&plan.created)
                        .all(|p| final_gpt.partitions.contains(p)),
                "Resulting GPT differs from the approved plan"
            );
        }
        check_idle(&disk)?;
        let esp_path = partition_path(&disk, &plan.esp)?;
        if plan.created.contains(&plan.esp) {
            progress("Formatting the new EFI partition");
            command("mkfs.fat", &["-F", "32", "-n", "SBM", &esp_path])?;
        }
        if let Some(hash) = &plan.roothash {
            let root = plan
                .created
                .iter()
                .find(|p| p.type_guid == core_input::root_type(CpuArch::X86_64))
                .context("Missing target root")?;
            let tree = plan
                .created
                .iter()
                .find(|p| p.type_guid == core_input::verity_type(CpuArch::X86_64))
                .context("Missing target verity")?;
            let data = partition_path(&disk, root)?;
            let hash_dev = partition_path(&disk, tree)?;
            let root_file = source.context("Missing verified source root")?;
            progress("Copying Recovery Linux to the internal drive");
            copy_payload(root_file, &data, plan.source_data_bytes)?;
            let tree_file = dir.join("verity.img");
            let tree = File::open(tree_file)?;
            let tree_size = tree.metadata()?.len();
            copy_payload(tree, &hash_dev, tree_size)?;
            progress("Verifying the copy");
            command("veritysetup", &["verify", &data, &hash_dev, hash])?;
        }

        progress("Writing Smart Boot Menu files");
        with_esp(&esp_path, false, |root| check_target_esp(root, &dir, &plan))?;
        with_esp(&esp_path, true, |root| {
            fs::create_dir_all(root.join("EFI"))?;
            fs::create_dir(root.join("EFI/sbm"))?;
            sync_write(&backup.join("esp-directory-created"), b"")?;
            for (name, expected) in &plan.artifacts {
                let dest = root.join(name);
                fs::create_dir_all(dest.parent().context("Missing ESP destination parent")?)?;
                let bytes = fs::read(dir.join(stage_name(name)?))?;
                sync_write(&dest, &bytes)?;
                ensure!(
                    digest(&fs::read(dest)?) == *expected,
                    "ESP readback differs"
                );
            }
            for file in &plan.carryover_files {
                let dest = root.join(&file.path);
                fs::create_dir_all(dest.parent().context("Missing ESP carryover parent")?)?;
                let bytes = file.read_verified(&dir)?;
                sync_write(&dest, &bytes)?;
                ensure!(
                    digest(&fs::read(dest)?) == file.sha256,
                    "ESP carryover readback differs"
                );
            }
            Ok(())
        })?;
        let esp_number = plan.esp.number.to_string();
        progress("Adding Smart Boot Menu to the UEFI boot order");
        command(
            "efibootmgr",
            &[
                "--create-only",
                "--bootnum",
                &plan.boot_number,
                "--disk",
                &disk.path,
                "--part",
                &esp_number,
                "--label",
                "Smart Boot Menu",
                "--loader",
                LOADER,
            ],
        )?;
        ensure!(
            verify_entry(&plan.boot_number, &plan.esp)?,
            "Firmware did not register the intended ESP and loader"
        );
        sync_write(&backup.join("entry-created"), b"")?;
        let mut order = vec![plan.boot_number.clone()];
        order.extend(plan.boot_order.iter().cloned());
        command("efibootmgr", &["--bootorder", &order.join(",")])?;
        ensure!(firmware()?.0 == order, "Firmware did not apply BootOrder");
        let receipt = maintenance::receipt_for(&plan);
        let bytes = serde_json::to_vec_pretty(&receipt)?;
        sync_write(&backup.join("install-receipt.json"), &bytes)?;
        with_esp(&esp_path, true, |root| {
            sync_write(&root.join(RECEIPT), &bytes)
        })?;
        sync_write(&backup.join("committed"), b"")?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = sync_write(&backup.join("failed.txt"), format!("{error:#}").as_bytes());
        bail!(
            "{error:#}. Installation stopped. Read the journal at {}",
            backup.display()
        );
    }
    if let Err(err) = fs::remove_dir_all(&dir) {
        eprintln!("Remove temporary installer files: {err}");
    }
    Ok(json!({"message": "Smart Boot Menu installed", "plan_id": id}))
}

fn check_target_esp(root: &Path, staged: &Path, plan: &Plan) -> Result<()> {
    ensure!(
        !root.join("EFI/sbm").try_exists()?,
        "EFI/sbm already exists"
    );
    let total = plan
        .artifacts
        .iter()
        .map(|(name, _)| Ok(fs::metadata(staged.join(stage_name(name)?))?.len()))
        .sum::<Result<u64>>()?
        + plan
            .carryover_files
            .iter()
            .map(|file| file.size)
            .sum::<u64>();
    ensure!(
        esp_free(root)? >= total + 193 * MIB,
        "ESP free space changed"
    );
    Ok(())
}

fn verify_entry(number: &str, esp: &gpt::GptPartition) -> Result<bool> {
    Ok(entry_matches(&command("efibootmgr", &["-v"])?, number, esp))
}

fn entry_matches(raw: &str, number: &str, esp: &gpt::GptPartition) -> bool {
    let prefix = format!("Boot{number}* Smart Boot Menu");
    let identity = format!(
        "hd({},gpt,{},0x{:x},0x{:x})/{}",
        esp.number,
        esp.unique_guid,
        esp.first_lba,
        esp.sectors(),
        LOADER
    )
    .to_ascii_lowercase();
    raw.lines()
        .any(|line| line.starts_with(&prefix) && line.to_ascii_lowercase().ends_with(&identity))
}

pub fn run() -> Result<()> {
    ensure!(
        Path::new("/sbin/sbm-init").exists() && Path::new("/sys/firmware/efi/efivars").is_dir(),
        "Requires UEFI Recovery Linux"
    );
    let _install = runtime_lock("internal-install.lock")?;
    let request: Request = serde_json::from_reader(io::stdin().lock())?;
    fs::create_dir_all(Path::new(RUN).join("components"))?;
    let _components = runtime_lock("components/mutation.lock")?;
    let _boot_esp = runtime_lock("boot-esp.lock")?;
    if matches!(request, Request::StageOta { .. } | Request::FullOta { .. }) {
        ensure!(
            !Path::new(RUN).join("lan-revoked").exists(),
            "LAN access has been revoked"
        );
    }
    let (disks, bitlocker) = disk_inventory()?;
    let response = match request {
        Request::Inspect => inspect(&disks, bitlocker),
        Request::StageOta { image, sha256 } => ota::stage(&disks, &image, &sha256)?,
        Request::FullOta {
            operation,
            sha256,
            bitlocker_ack,
        } => {
            ensure!(
                !bitlocker || bitlocker_ack,
                "Confirm BitLocker recovery-key availability before changing firmware boot settings"
            );
            ota::flow(&disks, &operation, &sha256)?
        }
        Request::PrepareResize {
            disk_id,
            partuuid,
            mib,
            download,
        } => serde_json::to_value(resize::prepare(&disks, &disk_id, partuuid, mib, download)?)?,

        Request::PrepareMaintenance { disk_id, operation } => serde_json::to_value(
            maintenance::prepare(&disks, &disk_id, operation, bitlocker)?,
        )?,
        Request::Prepare {
            disk_id,
            profile,
            esp,
            new_esp,
            placement,
            expected_partition_table_sha256,
            carry_dev_components,
        } => prepare(
            &disks,
            &disk_id,
            profile,
            InstallOptions {
                esp,
                new_esp,
                placement,
                expected_partition_table_sha256,
                carry_dev_components,
            },
            bitlocker,
        )?,
        Request::Apply {
            plan_id,
            bitlocker_ack,
            backup_ack,
            dev_components_ack,
        } => apply(
            &disks,
            &plan_id,
            bitlocker,
            bitlocker_ack,
            backup_ack,
            dev_components_ack,
        )?,
    };
    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}
