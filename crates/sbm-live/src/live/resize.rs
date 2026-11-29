use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Filesystem {
    Ext4,
    Ntfs,
    Btrfs,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Resize {
    storage: StorageOperationPlan,
    bitlocker: bool,
    before: gpt::GptPartition,
    after: gpt::GptPartition,
    filesystem: Filesystem,
    shrink_bytes: u64,
}

fn plan_path(id: &str) -> PathBuf {
    Path::new(RUN).join(format!("resize-plan-{id}.json"))
}

pub(super) fn prepared(id: &str) -> bool {
    plan_path(id).is_file()
}

impl Filesystem {
    fn probe(disk: &Disk, partition: &gpt::GptPartition) -> Result<(Self, String)> {
        let path = partition_path(disk, partition)?;
        let found = command("blkid", &["-p", "-s", "TYPE", "-o", "value", &path])?;
        let fs = match found.trim() {
            "ext4" => Self::Ext4,
            "ntfs" => Self::Ntfs,
            "btrfs" => Self::Btrfs,
            other => bail!(
                "{other} cannot be shrunk here. Prepare space with its OS or filesystem tools."
            ),
        };
        let ty = partition.type_guid.to_string();
        let allowed_type = match fs {
            Self::Ext4 | Self::Btrfs => ty == "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            Self::Ntfs => ty == "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        };
        ensure!(
            allowed_type && partition.attributes == 0,
            "The partition type or its GPT attributes protect it"
        );
        Ok((fs, path))
    }

    fn require_tools(self, download: bool) -> Result<()> {
        let (tools, packages): (&[&str], &[&str]) = match self {
            Self::Ext4 => (
                &["/sbin/e2fsck", "/usr/sbin/dumpe2fs", "/usr/sbin/resize2fs"],
                &["e2fsprogs", "e2fsprogs-extra"],
            ),
            Self::Ntfs => (
                &[
                    "/usr/sbin/ntfsresize",
                    "/usr/bin/ntfs-3g.probe",
                    "/usr/bin/ntfsinfo",
                ],
                &["ntfs-3g", "ntfs-3g-progs"],
            ),
            Self::Btrfs => (&["/sbin/btrfs"], &["btrfs-progs"]),
        };
        if tools.iter().all(|tool| Path::new(tool).is_file()) {
            return Ok(());
        }
        ensure!(
            download,
            "The optional {self:?} tools are required. Select the download option or use a verified offline package cache."
        );
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        ensure!(
            mountinfo
                .lines()
                .any(|line| line.split_whitespace().nth(4) == Some("/")
                    && line
                        .split_once(" - ")
                        .is_some_and(|(_, mount)| mount.starts_with("overlay "))),
            "Tool installation requires the Recovery Linux RAM overlay"
        );
        progress("Installing filesystem tools");
        let offline = Path::new(USB).join("EFI/sbm/cache/storage-packages");
        let mut args = vec!["--initdb", "--no-scripts"];
        let local: Vec<PathBuf>;
        if offline.is_dir() {
            local = fs::read_dir(offline)?
                .filter_map(Result::ok)
                .map(|item| item.path())
                .filter(|p| p.extension().is_some_and(|e| e == "apk"))
                .collect();
            ensure!(!local.is_empty(), "Offline storage package cache is empty");
            args.extend(["--no-network", "add"]);
            for pkg in &local {
                args.push(pkg.to_str().context("Invalid package filename")?);
            }
        } else {
            args.extend(["--no-cache", "add"]);
            args.extend_from_slice(packages);
        }
        command("apk", &args)?;
        ensure!(
            tools.iter().all(|tool| Path::new(tool).is_file()),
            "Required {self:?} tools were not installed"
        );
        Ok(())
    }

    fn preflight(self, path: &str, bytes: u64) -> Result<()> {
        match self {
            Self::Ext4 => {
                command("e2fsck", &["-f", "-n", path])
                    .context("ext4 must pass an offline read-only integrity check")?;
                let info = command("dumpe2fs", &["-h", path])?;
                let block = property(&info, "Block size:")?;
                ensure!(
                    block == 4096,
                    "Guided ext4 shrink requires 4 KiB filesystem blocks"
                );
                let minimum = property(
                    &command("resize2fs", &["-P", path])?,
                    "Estimated minimum size of the filesystem:",
                )?;
                ensure!(
                    bytes / block >= minimum.saturating_add(64 * MIB / block),
                    "Too little space above the ext4 minimum"
                );
            }
            Self::Ntfs => {
                command("ntfs-3g.probe", &["--readwrite", path])
                    .context("NTFS must be clean, fully shut down, and hibernation disabled")?;
                command("ntfsresize", &["--check", path])?;
                command("ntfsresize", &["--info", "--no-action", path])?;
                command(
                    "ntfsresize",
                    &["--no-action", "--size", &bytes.to_string(), path],
                )?;
            }
            Self::Btrfs => {
                command("btrfs", &["check", "--readonly", path])?;
                with_btrfs(path, false, |mount| {
                    let _ = btrfs_size(mount, path)?;
                    let minimum = command(
                        "btrfs",
                        &["inspect-internal", "min-dev-size", "--id", "1", mount],
                    )?;
                    let minimum: u64 = minimum
                        .split_whitespace()
                        .next()
                        .context("Missing Btrfs minimum size")?
                        .parse()?;
                    ensure!(
                        bytes >= minimum.saturating_add(64 * MIB),
                        "Too little space above the Btrfs minimum"
                    );
                    Ok(())
                })?;
            }
        }
        ensure!(
            self.actual(path)? > bytes,
            "Filesystem is already smaller than the proposed shrink size"
        );
        Ok(())
    }

    fn actual(self, path: &str) -> Result<u64> {
        match self {
            Self::Ext4 => {
                let info = command("dumpe2fs", &["-h", path])?;
                property(&info, "Block count:")?
                    .checked_mul(property(&info, "Block size:")?)
                    .context("Invalid ext4 size")
            }
            Self::Ntfs => {
                let info = command("ntfsinfo", &["--force", "-m", path])?;
                property(&info, "Volume Size in Clusters:")?
                    .checked_mul(property(&info, "Cluster Size:")?)
                    .context("Invalid NTFS size")
            }
            Self::Btrfs => with_btrfs(path, false, |mount| btrfs_size(mount, path)),
        }
    }

    fn shrink(self, path: &str, bytes: u64) -> Result<()> {
        match self {
            Self::Ext4 => {
                command("resize2fs", &[path, &(bytes / 4096).to_string()])?;
            }
            Self::Ntfs => {
                command(
                    "ntfsresize",
                    &["--force", "--size", &bytes.to_string(), path],
                )?;
            }
            Self::Btrfs => with_btrfs(path, true, |mount| {
                let _ = btrfs_size(mount, path)?;
                command(
                    "btrfs",
                    &["filesystem", "resize", &format!("1:{bytes}"), mount],
                )?;
                Ok(())
            })?,
        }
        ensure!(
            self.actual(path)? <= bytes,
            "Shrunk filesystem exceeds the approved limit"
        );
        Ok(())
    }

    fn grow(self, path: &str, capacity: u64) -> Result<()> {
        match self {
            Self::Ext4 => {
                command("resize2fs", &[path])?;
                command("e2fsck", &["-f", "-n", path])?;
            }
            Self::Ntfs => {
                // The successful first invocation marks the volume for Windows chkdsk.
                command(
                    "ntfsresize",
                    &[
                        "--force",
                        "--force",
                        "--no-action",
                        "--size",
                        &capacity.to_string(),
                        path,
                    ],
                )?;
                command(
                    "ntfsresize",
                    &["--force", "--force", "--size", &capacity.to_string(), path],
                )?;
            }
            Self::Btrfs => with_btrfs(path, true, |mount| {
                let _ = btrfs_size(mount, path)?;
                command("btrfs", &["filesystem", "resize", "1:max", mount])?;
                Ok(())
            })?,
        }
        let size = self.actual(path)?;
        ensure!(
            size <= capacity && capacity - size < MIB,
            "Filesystem did not grow to the verified partition size"
        );
        Ok(())
    }
}

fn property(text: &str, key: &str) -> Result<u64> {
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(key))
        .context(format!("Missing {key}"))?;
    Ok(value
        .split_whitespace()
        .next()
        .context("Missing size value")?
        .parse()?)
}

fn with_btrfs<T>(device: &str, writable: bool, task: impl FnOnce(&str) -> Result<T>) -> Result<T> {
    let mount = tempfile::tempdir_in(RUN)?;
    let path = mount.path().to_str().context("Invalid Btrfs mount path")?;
    let options = if writable {
        "rw,nodev,nosuid,noexec"
    } else {
        "ro,nologreplay,nodev,nosuid,noexec"
    };
    command("mount", &["-t", "btrfs", "-o", options, device, path])?;
    let result = task(path);
    let unmount = command("umount", &[path]);
    if unmount.is_err() {
        let _ = mount.keep();
    }
    unmount?;
    result
}

fn btrfs_size(mount: &str, device: &str) -> Result<u64> {
    let report = command("btrfs", &["filesystem", "show", "--raw", mount])?;
    let mut rows = report
        .lines()
        .filter(|line| line.trim_start().starts_with("devid "));
    let row = rows.next().context("Missing Btrfs device geometry")?;
    let fields: Vec<_> = row.split_whitespace().collect();
    ensure!(
        rows.next().is_none() && fields.get(1) == Some(&"1") && fields.last() == Some(&device),
        "Only single-device Btrfs volumes with device ID 1 can be resized"
    );
    Ok(fields
        .get(3)
        .context("Missing Btrfs device size")?
        .parse()?)
}

pub(super) fn prepare(
    disks: &[Disk],
    disk_id: &str,
    partuuid: gpt::Guid,
    mib: u64,
    download: bool,
) -> Result<Resize> {
    let _ = usb_source(disks)?;
    let disk = select_disk(disks, disk_id)?;
    let table = gpt(disk)?;
    eligible(disk, &table)?;
    check_idle(disk)?;
    let before = table
        .partitions
        .iter()
        .find(|p| p.unique_guid == partuuid)
        .context("Partition is unavailable")?
        .clone();
    let (filesystem, path) = Filesystem::probe(disk, &before)?;
    ensure!(mib >= 64, "Prepare at least 64 MiB");
    let sectors = mib
        .checked_mul(ALIGN)
        .context("Requested space is too large")?;
    let next = (before.last_lba + 1)
        .checked_sub(sectors)
        .context("Requested space exceeds the partition")?
        / ALIGN
        * ALIGN;
    let mut after = before.clone();
    after.last_lba = next
        .checked_sub(1)
        .filter(|end| *end > before.first_lba)
        .context("Partition would be too small")?;
    let shrink_bytes = after
        .size()
        .checked_sub(64 * MIB)
        .context("Insufficient safety margin")?;
    filesystem.require_tools(download)?;
    progress("Checking the filesystem");
    filesystem.preflight(&path, shrink_bytes)?;
    let id = random_uuid()?;
    let mut summary = vec![
        format!(
            "{} ({}) · {filesystem:?} {path}",
            disk.identity.model, disk.path
        ),
        format!("Old GPT range {}–{}", before.first_lba, before.last_lba),
        format!("New GPT range {}–{}", after.first_lba, after.last_lba),
        format!(
            "Free sectors {}–{} after the partition",
            after.last_lba + 1,
            before.last_lba
        ),
        "Shrink the filesystem first, shorten the GPT end, then grow it to fit.".into(),
        "Filesystem checks and resizing can take a long time, depending on the amount of data."
            .into(),
        "Have a current data backup. Interruptions can leave the filesystem inconsistent.".into(),
    ];
    if filesystem == Filesystem::Ntfs {
        summary.push("Windows will run chkdsk after the resize.".into());
    }
    let plan = Resize {
        storage: StorageOperationPlan {
            schema_version: "1.0".into(),
            plan_id: id.clone(),
            target_disk: disk.identity.clone(),
            expected_partition_table_sha256: table.table_sha256(),
            operations: vec![StorageOp::ResizePartition {
                partition_guid: partuuid.to_string(),
                new_end_lba: after.last_lba,
            }],
            destructive: true,
            reversible: false,
            touched_protected_classes: vec![],
            dry_run_summary: summary,
        },
        bitlocker: false,
        before,
        after,
        filesystem,
        shrink_bytes,
    };
    sync_write(&plan_path(&id), &serde_json::to_vec(&plan)?)?;
    Ok(plan)
}

pub(super) fn apply(disks: &[Disk], id: &str, ack: bool) -> Result<Value> {
    ensure!(
        ack,
        "Confirm that you have a current backup before resizing"
    );
    let file = plan_path(id);
    let plan: Resize = serde_json::from_slice(&fs::read(&file)?)?;
    let _ = usb_source(disks)?;
    let disk = select_disk(disks, &plan.storage.target_disk.stable_id)?;
    let table = gpt(disk)?;
    eligible(disk, &table)?;
    check_idle(disk)?;
    ensure!(
        plan.storage.plan_id == id
            && disk.identity == plan.storage.target_disk
            && table.table_sha256() == plan.storage.expected_partition_table_sha256,
        "Disk identity or GPT changed"
    );
    let (filesystem, path) = Filesystem::probe(disk, &plan.before)?;
    ensure!(filesystem == plan.filesystem, "Filesystem changed");
    filesystem.require_tools(false)?;
    progress("Checking the filesystem");
    filesystem.preflight(&path, plan.shrink_bytes)?;

    let backup = Path::new(USB)
        .join("EFI/sbm/state/install-transactions")
        .join(id);
    fs::create_dir_all(backup.parent().context("Missing backup parent")?)?;
    fs::create_dir(&backup)?;
    command(
        "sgdisk",
        &[
            &format!("--backup={}/gpt.bin", backup.display()),
            &disk.path,
        ],
    )?;
    File::open(backup.join("gpt.bin"))?.sync_all()?;
    sync_write(
        &backup.join("resize.json"),
        &serde_json::to_vec_pretty(&plan)?,
    )?;
    sync_write(
        &backup.join("firmware-before.txt"),
        command("efibootmgr", &["-v"])?.as_bytes(),
    )?;
    File::open(backup.parent().context("Missing backup parent")?)?.sync_all()?;
    fs::remove_file(file)?;
    let result = (|| -> Result<()> {
        check_idle(disk)?;
        progress("Shrinking the filesystem");
        filesystem.shrink(&path, plan.shrink_bytes)?;
        sync_write(&backup.join("filesystem-shrunk"), b"")?;
        check_idle(disk)?;
        ensure!(
            gpt(disk)?.table_sha256() == table.table_sha256(),
            "GPT changed during filesystem shrink"
        );
        let p = &plan.after;
        let args = [
            "--set-alignment=1".into(),
            format!("--delete={}", p.number),
            format!("--new={}:{}:{}", p.number, p.first_lba, p.last_lba),
            format!("--typecode={}:{}", p.number, p.type_guid),
            format!("--partition-guid={}:{}", p.number, p.unique_guid),
            format!("--change-name={}:{}", p.number, p.name),
            disk.path.clone(),
        ];
        progress("Updating the partition table");
        command(
            "sgdisk",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )?;
        command("partprobe", &[&disk.path])?;
        let mut expected = table;
        let part = expected
            .partitions
            .iter_mut()
            .find(|p| p.number == plan.after.number)
            .context("Expected GPT partition missing")?;
        *part = plan.after.clone();
        ensure!(
            gpt(disk)?.table_sha256() == expected.table_sha256(),
            "Partition table did not match the reviewed plan"
        );
        sync_write(&backup.join("gpt-shortened"), b"")?;
        check_idle(disk)?;
        let new_path = partition_path(disk, &plan.after)?;
        progress("Growing the filesystem to fit");
        filesystem.grow(&new_path, plan.after.size())?;
        sync_write(&backup.join("committed"), b"")?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = sync_write(&backup.join("failed.txt"), format!("{err:#}").as_bytes());
        bail!(
            "{err:#}. See {} for the completed steps and GPT backup. Inspect the filesystem size before any further changes.",
            backup.display()
        );
    }
    let msg = if filesystem == Filesystem::Ntfs {
        "Space prepared. Windows will run chkdsk. Inspect again before installing."
    } else {
        "Space prepared. Inspect again to review a new install plan."
    };
    Ok(json!({"message": msg, "plan_id": id}))
}
