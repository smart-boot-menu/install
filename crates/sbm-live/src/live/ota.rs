use super::*;
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::process::Stdio;

use sbm_plan::release::{MediaCheck, verify_media};

const STATE: &str = "EFI/sbm/state/full-ota";
const BOOT_FILE: &str = "\\EFI\\BOOT\\BOOTX64.EFI";
pub(super) const ACTIVE_RECEIPT: &str = "EFI/sbm/state/full-ota/receipt.json";
const LOADER_FILE: &str = "EFI/sbm/sbm-x86_64.efi";
const PREVIOUS_ESP: &str = "EFI/sbm/state/full-ota/fallback-esp.txt";

#[derive(Serialize, Deserialize)]
struct Receipt {
    disk: DiskIdentity,
    version: String,
    sha256: String,
    before: Vec<String>,
    original: gpt::GptPartition,
    original_named_loader: bool,
    esp: gpt::GptPartition,
    root: gpt::GptPartition,
    hash: gpt::GptPartition,
    trial: String,
}

fn root_part<'a>(disk: &Disk, table: &'a gpt::Gpt, source: &str) -> Result<&'a gpt::GptPartition> {
    table
        .partitions
        .iter()
        .find(|p| partition_path(disk, p).is_ok_and(|path| path == source))
        .context("Cannot identify the running Recovery Linux partition")
}

fn boot_esp<'a>(disk: &Disk, table: &'a gpt::Gpt) -> Result<&'a gpt::GptPartition> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    for esp in table.by_type(gpt::types::esp()) {
        let path = partition_path(disk, esp)?;
        let dev = fs::read_to_string(device_sysfs(&path)?.join("dev"))?;
        if mounts.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.nth(2) == Some(dev.trim()) && fields.nth(1) == Some(USB)
        }) {
            return Ok(esp);
        }
    }
    bail!("Cannot identify the Recovery Linux USB ESP")
}

fn entry(disk: &Disk, esp: &gpt::GptPartition, boot_file: &str, label: &str) -> Result<String> {
    let path = format!(
        "hd({},gpt,{},0x{:x},0x{:x})/{boot_file}",
        esp.number,
        esp.unique_guid,
        esp.first_lba,
        esp.sectors()
    )
    .to_ascii_lowercase();
    let find = || -> Result<Option<String>> {
        let report = command("efibootmgr", &["-v"])?;
        let mut matches = report.lines().filter_map(|line| {
            let id = line.strip_prefix("Boot")?.get(..4)?;
            (id.bytes().all(|b| b.is_ascii_hexdigit())
                && line.as_bytes().get(8) == Some(&b'*')
                && line.to_ascii_lowercase().ends_with(&path))
            .then(|| id.to_ascii_uppercase())
        });
        let hit = matches.next();
        ensure!(
            matches.next().is_none(),
            "Ambiguous firmware entries for the OTA ESP"
        );
        Ok(hit)
    };
    if let Some(found) = find()? {
        return Ok(found);
    }
    command(
        "efibootmgr",
        &[
            "--create-only",
            "--disk",
            &disk.path,
            "--part",
            &esp.number.to_string(),
            "--label",
            label,
            "--loader",
            boot_file,
        ],
    )?;
    find()?.context("Firmware did not create the exact requested boot entry")
}

fn next_boot(id: &str) -> Result<()> {
    let report = command("efibootmgr", &[])?;
    ensure!(
        !report.lines().any(|line| line.starts_with("BootNext:")),
        "Another firmware one-shot boot is already scheduled"
    );
    command("efibootmgr", &["--bootnext", id])?;
    let expected = format!("BootNext: {id}");
    ensure!(
        command("efibootmgr", &[])?
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&expected)),
        "Firmware did not apply BootNext"
    );
    Ok(())
}

fn read_root_metadata(
    image: &File,
    offset: u64,
    name: &str,
    cap: usize,
) -> Result<Option<Vec<u8>>> {
    let image = format!("/proc/{}/fd/{}", std::process::id(), image.as_raw_fd());
    let mut reader = Command::new("unsquashfs")
        .args([
            "-processors",
            "1",
            "-offset",
            &offset.to_string(),
            "-cat",
            &image,
            name,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Read incoming Recovery Linux trust metadata with unsquashfs")?;
    let mut bytes = Vec::new();
    let read = reader
        .stdout
        .take()
        .context("Missing image metadata stream")?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > cap {
        let _ = reader.kill();
    }
    let status = reader.wait()?;
    read?;
    ensure!(
        bytes.len() <= cap,
        "Incoming Recovery Linux metadata exceeds its size limit"
    );
    Ok((status.success() && !bytes.is_empty()).then_some(bytes))
}

fn preservation_files(image: &File, root_offset: u64) -> Result<Vec<components::ComponentFile>> {
    let esp = Path::new(USB);
    let component_state = esp.join("EFI/sbm/components").try_exists()?
        || esp.join(components::DEV_KEYS).try_exists()?;
    let incoming = if component_state {
        let release = read_root_metadata(
            image,
            root_offset,
            components::RELEASE,
            components::RELEASE_MAX,
        )?
        .context("Incoming Recovery Linux release metadata is missing")?;
        let keys = read_root_metadata(
            image,
            root_offset,
            components::RELEASE_KEYS,
            sbm_protocol::TRUST_KEYS_MAX_BYTES,
        )?;
        components::Base::parse(&release, keys.as_deref())?
    } else {
        components::Base::parse(b"", None)?
    };
    let (mut files, _) = components::collect(
        esp,
        source_loader(esp),
        Profile::Full,
        true,
        Some(&incoming),
    )?;
    for (path, cap) in [
        (SSH_HOST_KEY, 16 * 1024),
        (REMOTE, 256 * 1024),
        (WIFI, 256 * 1024),
    ] {
        if let Some(bytes) = components::read_bounded(&esp.join(path), cap)? {
            files.push(components::ComponentFile {
                path: path.into(),
                bytes,
            });
        }
    }
    Ok(files)
}

fn preserve_configs<T: fatfs::ReadWriteSeek>(
    image_esp: &fatfs::FileSystem<T>,
    files: &[components::ComponentFile],
) -> Result<()> {
    let stats = image_esp.stats()?;
    let cluster = u64::from(stats.cluster_size());
    let bytes = files
        .iter()
        .map(|file| (file.bytes.len() as u64).div_ceil(cluster) * cluster)
        .sum::<u64>();
    ensure!(
        u64::from(stats.free_clusters()) * cluster >= bytes + 4 * MIB,
        "insufficient_esp_space: the incoming OTA ESP cannot hold the verified carryover files"
    );
    let root = image_esp.root_dir();
    root.rename(FALLBACK_MENU, &root, LOADER_FILE)?;
    for file in files {
        let mut path = file.path.split('/').peekable();
        let mut dir = root.clone();
        while let Some(part) = path.next() {
            if path.peek().is_some() {
                dir = dir.create_dir(part)?;
            } else {
                let mut output = dir.create_file(part)?;
                output.truncate()?;
                output.write_all(&file.bytes)?;
                output.flush()?;
            }
        }
    }
    Ok(())
}

fn copy_extent(image: &File, source: &gpt::GptPartition, dest: &str) -> Result<()> {
    let mut input = image.try_clone()?;
    input.seek(SeekFrom::Start(source.offset()))?;
    let mut input = input.take(source.size());
    let mut output = OpenOptions::new().write(true).open(dest)?;
    ensure!(
        io::copy(&mut input, &mut output)? == source.size(),
        "Short OTA partition copy"
    );
    output.sync_all()?;
    let expected = sbm_media::io::sha256_range(image, source.offset(), source.size())?;
    let actual = sbm_media::io::sha256_range(&File::open(dest)?, 0, source.size())
        .context("OTA partition readback failed")?;
    ensure!(actual == expected, "OTA partition readback failed");
    Ok(())
}

fn staging_table(disk: &Disk) -> Result<(gpt::Gpt, gpt::Gpt)> {
    let original = usb_source_gpt(disk)?;
    let physical_sectors = disk.identity.size_bytes / 512;
    if original.total_sectors == physical_sectors {
        return Ok((original.clone(), original));
    }
    let mut device = File::open(&disk.path)?;
    device.seek(SeekFrom::Start(disk.identity.size_bytes - 512))?;
    let mut signature = [0_u8; 8];
    device.read_exact(&mut signature)?;
    ensure!(
        &signature != b"EFI PART",
        "A second GPT header exists at the end of the USB"
    );
    let mut expanded = original.clone();
    expanded.total_sectors = physical_sectors;
    expanded.alternate_lba = expanded.total_sectors - 1;
    expanded.last_usable_lba = gpt::usable_range(expanded.total_sectors).1;
    Ok((original, expanded))
}

fn create_partitions(
    disk: &Disk,
    original: &gpt::Gpt,
    added: &[gpt::GptPartition],
    expand: bool,
) -> Result<()> {
    let mut args = vec!["--set-alignment=1".to_owned()];
    if expand {
        args.push("--move-second-header".into());
    }
    for p in added {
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
    command(
        "sgdisk",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let after = gpt(disk)?;
    ensure!(
        after.total_sectors == original.total_sectors
            && after.last_usable_lba == original.last_usable_lba
            && after.disk_guid == original.disk_guid
            && after.partitions.len() == original.partitions.len() + added.len()
            && original
                .partitions
                .iter()
                .chain(added)
                .all(|p| after.partitions.contains(p)),
        "Unexpected GPT after OTA staging"
    );
    // The active root and ESP keep BLKRRPART busy. Add only the new ranges to
    // the kernel, leaving all current mounts and devices alone.
    for p in added {
        let (devices, _) = disk_inventory()?;
        let current = select_disk(&devices, &disk.identity.stable_id)?;
        ensure!(current.identity == disk.identity, "The USB device changed");
        if partition_path(current, p).is_err() {
            command(
                "partx",
                &["--add", "--nr", &p.number.to_string(), &disk.path],
            )?;
        }
    }
    Ok(())
}

pub(super) fn stage(disks: &[Disk], image_path: &Path, sha256: &str) -> Result<Value> {
    ensure!(
        std::env::consts::ARCH == "x86_64",
        "Full OTA currently supports x86_64 Recovery Linux"
    );
    secure_boot_off()?;
    let usb = usb_source(disks)?;
    ensure!(
        !usb.identity.read_only && usb.identity.logical_sector_size == 512,
        "Full OTA requires a writable 512-byte-sector USB"
    );
    ensure!(
        disks
            .iter()
            .filter(|disk| disk.identity.gpt_disk_guid == usb.identity.gpt_disk_guid)
            .count()
            == 1,
        "Ambiguous USB disk GUID"
    );
    command("partx", &["--version"])?;
    command("sgdisk", &["--version"])?;
    let verified = verify_media(image_path, &MediaCheck::default())?;
    ensure!(
        verified.sha256 == sha256 && !verified.fixture && verified.arches.len() == 1,
        "A verified single-architecture production image is required"
    );
    let payload = verified
        .arch(CpuArch::X86_64)
        .context("The image does not contain x86_64 Recovery Linux")?;
    let image = OpenOptions::new().read(true).write(true).open(image_path)?;
    let incoming = gpt::read_gpt_strict(&image, image.metadata()?.len(), "OTA image")?;
    let candidate_esp = incoming
        .by_type(gpt::types::esp())
        .into_iter()
        .next()
        .context("Missing image ESP")?;
    let candidate_root = incoming
        .partitions
        .iter()
        .find(|p| p.number == payload.root.number)
        .context("Missing image root")?;
    let candidate_hash = incoming
        .partitions
        .iter()
        .find(|p| p.number == payload.verity.number)
        .context("Missing image verity tree")?;
    let candidates = [candidate_esp, candidate_root, candidate_hash];
    ensure!(
        candidates
            .iter()
            .all(|p| p.attributes & !(gpt::ATTR_READ_ONLY | gpt::ATTR_NO_AUTO) == 0),
        "Unsupported OTA partition attributes"
    );
    for p in candidates {
        ensure!(
            !disks
                .iter()
                .flat_map(|d| &d.children)
                .any(|d| d.guid.eq_ignore_ascii_case(&p.unique_guid.to_string())),
            "The OTA image PARTUUID already exists; use a different build or resume the staged update"
        );
    }
    // Rename the verified loader in the temporary regular file before the
    // FAT partition is ever visible to firmware. A power cut cannot expose
    // an extra fallback loader to an older picker.
    let preserved = preservation_files(&image, candidate_root.offset())?;
    let image_esp = fatfs::FileSystem::new(
        sbm_media::io::Slice::writable(&image, candidate_esp.offset(), candidate_esp.size()),
        fatfs::FsOptions::new().update_accessed_date(false),
    )?;
    preserve_configs(&image_esp, &preserved)?;
    image_esp.unmount()?;
    image.sync_all()?;
    let _bootnext = runtime_lock("bootnext.lock")?;
    let (table, expanded) = staging_table(usb)?;
    let original = boot_esp(usb, &table)?.clone();
    let source = fs::read_to_string(format!("{RUN}/root-source"))?;
    let _running = root_part(usb, &table, source.trim())?;
    let alloc = candidates.map(|p| {
        (
            p.size(),
            p.type_guid,
            p.unique_guid,
            p.name.as_str(),
            p.attributes,
        )
    });
    let parts = allocate(&expanded, &alloc, None)?;
    let (before, _) = firmware()?;
    let state = Path::new(USB).join(STATE);
    fs::create_dir_all(&state)?;
    let dir = state.join(&verified.sha256);
    fs::create_dir(&dir).context("An OTA journal already exists for this image")?;
    File::open(&state)?.sync_all()?;
    command(
        "sgdisk",
        &[&format!("--backup={}/gpt.bin", dir.display()), &usb.path],
    )?;
    File::open(dir.join("gpt.bin"))?.sync_all()?;
    sync_write(
        &dir.join("plan.json"),
        &serde_json::to_vec(&json!({
            "disk": usb.identity, "original": original, "before": before,
            "expected_partition_table_sha256": table.table_sha256(), "staged": parts
        }))?,
    )?;
    let (devices, _) = disk_inventory()?;
    let fresh = usb_source(&devices)?;
    ensure!(
        fresh.identity == usb.identity
            && staging_table(fresh)? == (table.clone(), expanded.clone())
            && firmware()?.0 == before,
        "USB or firmware changed after OTA verification"
    );
    create_partitions(
        fresh,
        &expanded,
        &parts,
        table.total_sectors != expanded.total_sectors,
    )?;
    let (devices, _) = disk_inventory()?;
    let usb = usb_source(&devices)?;
    ensure!(usb.identity == fresh.identity, "The USB device changed");
    for (p, candidate) in parts.iter().zip(candidates) {
        copy_extent(&image, candidate, &partition_path(usb, p)?)?;
    }
    let trial = entry(usb, &parts[0], LOADER, "Smart Boot Menu update")?;
    ensure!(
        firmware()?.0 == before,
        "Firmware changed BootOrder while registering the trial"
    );
    let receipt = Receipt {
        disk: usb.identity.clone(),
        version: verified.release_version,
        sha256: verified.sha256,
        before,
        original,
        original_named_loader: Path::new(USB).join(ACTIVE_RECEIPT).is_file(),
        esp: parts[0].clone(),
        root: parts[1].clone(),
        hash: parts[2].clone(),
        trial,
    };
    let bytes = serde_json::to_vec_pretty(&receipt)?;
    with_esp(&partition_path(usb, &receipt.esp)?, true, |root| {
        let mut policy: sbm_protocol::BootPolicy = serde_json::from_str(&verified.policy_json)?;
        policy.one_shot = Some(sbm_protocol::OneShotBoot {
            target_id: sbm_types::BootTargetId("sbm-core:slot-a".into()),
            command_id: None,
            expires_at_unix: None,
            consumed: false,
        });
        let policy_path = root.join("EFI/sbm/policy.json");
        let staged_policy = root.join("EFI/sbm/policy.json.ota.tmp");
        sync_write(&staged_policy, &serde_json::to_vec(&policy)?)?;
        fs::rename(staged_policy, &policy_path)?;
        File::open(
            policy_path
                .parent()
                .context("Missing OTA policy directory")?,
        )?
        .sync_all()?;
        let state = root.join(STATE);
        fs::create_dir_all(&state)?;
        let fallback = if receipt.original_named_loader {
            fs::read_to_string(Path::new(USB).join(PREVIOUS_ESP))?
        } else {
            receipt.original.unique_guid.to_string()
        };
        let _: gpt::Guid = fallback.trim().parse().map_err(anyhow::Error::msg)?;
        sync_write(&root.join(PREVIOUS_ESP), fallback.trim().as_bytes())?;
        sync_write(&state.join("receipt.json"), &bytes)
    })?;
    sync_write(&dir.join("receipt.json"), &bytes)?;
    Ok(
        json!({"state": "staged", "version": receipt.version, "sha256": receipt.sha256,
        "trial": receipt.trial, "journal": dir}),
    )
}

pub(super) fn flow(disks: &[Disk], operation: &str, sha256: &str) -> Result<Value> {
    let _bootnext = runtime_lock("bootnext.lock")?;
    ensure!(
        sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid image SHA-256"
    );
    let usb = usb_source(disks)?;
    let table = gpt(usb)?;
    let esp = boot_esp(usb, &table)?;
    let state = Path::new(USB).join(STATE);
    let path = if operation == "trial" {
        state.join(sha256).join("receipt.json")
    } else {
        state.join("receipt.json")
    };
    let r: Receipt = serde_json::from_slice(
        &fs::read(&path).context("No matching staged OTA receipt on this ESP")?,
    )?;
    ensure!(
        r.sha256 == sha256
            && r.disk == usb.identity
            && [&r.original, &r.esp, &r.root, &r.hash]
                .into_iter()
                .all(|p| table.partitions.contains(p)),
        "Staged OTA partition identities changed"
    );
    let original_device = partition_path(usb, &r.original)?;
    let new_entry = entry(usb, &r.esp, LOADER, "Smart Boot Menu update")?;
    ensure!(new_entry == r.trial, "The OTA firmware entry changed");
    let (order, ids) = firmware()?;
    let state = match operation {
        "trial" => {
            ensure!(
                *esp == r.original && order == r.before,
                "Trial must start from the original USB and BootOrder"
            );
            next_boot(&new_entry)?;
            "trial_scheduled"
        }
        "activate" => {
            let source = fs::read_to_string(format!("{RUN}/root-source"))?;
            ensure!(
                *esp == r.esp && *root_part(usb, &table, source.trim())? == r.root,
                "Boot the trial into Recovery Linux before activating it"
            );
            ensure!(
                order == r.before || order.first() == Some(&new_entry),
                "Firmware BootOrder changed during the trial"
            );
            let desired = std::iter::once(&new_entry)
                .chain(order.iter().filter(|id| **id != new_entry))
                .cloned()
                .collect::<Vec<_>>();
            command("efibootmgr", &["--bootorder", &desired.join(",")])?;
            ensure!(
                firmware()?.0 == desired,
                "Firmware did not activate the selected entry"
            );
            "activated"
        }
        "rollback" => {
            ensure!(
                *esp == r.esp,
                "Rollback must start from the updated Recovery Linux"
            );
            with_esp(&original_device, false, |root| {
                ensure!(
                    root.join(if r.original_named_loader {
                        LOADER_FILE
                    } else {
                        "EFI/BOOT/BOOTX64.EFI"
                    })
                    .is_file(),
                    "Original USB loader is missing"
                );
                Ok(())
            })?;
            let original = entry(
                usb,
                &r.original,
                if r.original_named_loader {
                    LOADER
                } else {
                    BOOT_FILE
                },
                "Smart Boot Menu previous",
            )?;
            let mut desired = Vec::new();
            for id in std::iter::once(&original)
                .chain(r.before.iter())
                .chain(order.iter())
            {
                if id != &new_entry
                    && (ids.contains(id) || id == &original)
                    && !desired.contains(id)
                {
                    desired.push(id.clone());
                }
            }
            command("efibootmgr", &["--bootorder", &desired.join(",")])?;
            ensure!(
                firmware()?.0 == desired,
                "Firmware rollback BootOrder did not match"
            );
            "rolled_back"
        }
        _ => bail!("Invalid full OTA operation"),
    };
    Ok(json!({"state": state, "version": r.version, "sha256": r.sha256}))
}
