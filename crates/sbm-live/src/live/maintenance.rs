use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Operation {
    Repair,
    Uninstall,
    RemovePartitions,
    Rollback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Receipt {
    pub schema: String,
    #[serde(default)]
    pub release_version: String,
    pub plan_id: String,
    pub disk: DiskIdentity,
    pub profile: Profile,
    pub esp: gpt::GptPartition,
    pub created: Vec<gpt::GptPartition>,
    pub files: Vec<(String, String)>,
    pub prior_boot_order: Vec<String>,
    pub boot_number: String,
    pub loader: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Maintenance {
    pub storage: StorageOperationPlan,
    pub bitlocker: bool,
    operation: Operation,
    receipt: Receipt,
    boot_order: Vec<String>,
    entry: Option<String>,
}

fn validated_id(id: &str) -> Result<()> {
    ensure!(sbm_protocol::is_uuid_v4(id), "Invalid operation ID");
    Ok(())
}

fn receipt_backup(id: &str) -> Result<PathBuf> {
    validated_id(id)?;
    Ok(Path::new(USB)
        .join("EFI/sbm/state/install-transactions")
        .join(id))
}

fn component_directory(relative: &str) -> bool {
    matches!(
        relative,
        "efi/sbm/components"
            | "efi/sbm/components/common"
            | "efi/sbm/components/common/logos"
            | "efi/sbm/components/x86_64"
            | "efi/sbm/components/aarch64"
            | "efi/sbm/trust"
            | "efi/sbm/cache"
            | "efi/sbm/cache/logos"
    )
}

fn component_file(relative: &str) -> bool {
    use sbm_types::is_valid_asset_name;
    let relative = relative.trim_end_matches(".tmp").trim_end_matches(".new");
    if matches!(
        relative,
        "efi/sbm/sbm-x86_64.efi.prev"
            | "efi/sbm/sbm-aa64.efi.prev"
            | "efi/sbm/bundle.json"
            | "efi/sbm/bundle.json.prev"
            | "efi/sbm/trust/dev-keys.json"
            | "efi/sbm/components/common/ledger.json"
            | "efi/sbm/components/common/uefi-bundle.sig.json"
            | "efi/sbm/components/common/uefi-bundle.prev.sig.json"
    ) {
        return true;
    }
    if let Some(file) = relative.strip_prefix("efi/sbm/cache/logos/") {
        return file
            .strip_suffix(".qoi")
            .or_else(|| file.strip_suffix(".qoi.prev"))
            .is_some_and(is_valid_asset_name);
    }
    if let Some(file) = relative.strip_prefix("efi/sbm/components/common/logos/") {
        return file
            .strip_suffix(".prev.sig.json")
            .or_else(|| file.strip_suffix(".sig.json"))
            .is_some_and(is_valid_asset_name);
    }
    let Some(file) = relative
        .strip_prefix("efi/sbm/components/x86_64/")
        .or_else(|| relative.strip_prefix("efi/sbm/components/aarch64/"))
    else {
        return false;
    };
    if matches!(
        file,
        "ledger.json" | "quarantine.json" | "uefi-ui.trial.armed" | "uefi-ui.boot-state.json"
    ) {
        return true;
    }
    ComponentId::LINUX.into_iter().any(|id| {
        file.strip_prefix(id.as_str()).is_some_and(|suffix| {
            matches!(
                suffix,
                ".bin" | ".prev.bin" | ".sig.json" | ".prev.sig.json"
            )
        })
    }) || ["uefi-boot", "uefi-ui"].into_iter().any(|id| {
        file.strip_prefix(id).is_some_and(|suffix| {
            matches!(
                suffix,
                ".efi"
                    | ".prev.efi"
                    | ".sig.json"
                    | ".prev.sig.json"
                    | ".trial.efi"
                    | ".trial.sig.json"
                    | ".trial.meta.json"
            )
        })
    })
}

fn check_files(root: &Path, receipt: &Receipt, partial: bool) -> Result<()> {
    let sbm = root.join("EFI/sbm");
    if !sbm.try_exists()? && partial {
        return Ok(());
    }
    let mut pending = vec![sbm];
    while let Some(folder) = pending.pop() {
        for item in fs::read_dir(folder)? {
            let item = item?;
            let item_path = item.path();
            let relative = item_path
                .strip_prefix(root)?
                .to_str()
                .context("Invalid ESP filename")?;
            let relative = relative.to_ascii_lowercase();
            let kind = item.file_type()?;
            if kind.is_dir() {
                let known = [
                    "efi/sbm/recovery",
                    "efi/sbm/recovery/slot-a",
                    "efi/sbm/state",
                    "efi/sbm/handoff",
                    "efi/sbm/logs",
                ];
                ensure!(
                    known.contains(&relative.as_str())
                        || component_directory(&relative)
                        || ["efi/sbm/state/", "efi/sbm/handoff/", "efi/sbm/logs/"]
                            .iter()
                            .any(|prefix| relative.starts_with(prefix)),
                    "Unknown directory {relative} under EFI/sbm"
                );
                pending.push(item_path);
            } else if !kind.is_file() {
                bail!("Unknown file type for {relative} under EFI/sbm");
            } else if let Some((name, hash)) = receipt
                .files
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&relative))
            {
                if digest(&fs::read(&item_path)?) != *hash {
                    ensure!(name == MENU, "Installed file {relative} changed");
                    components::verified_loader(root, MENU)
                        .with_context(|| format!("Installed file {relative} changed"))?;
                }
            } else {
                let runtime = ["efi/sbm/state/", "efi/sbm/handoff/", "efi/sbm/logs/"];
                ensure!(
                    relative == RECEIPT.to_ascii_lowercase()
                        || [REMOTE, WIFI, SSH_HOST_KEY]
                            .iter()
                            .any(|path| path.eq_ignore_ascii_case(&relative))
                        || runtime.iter().any(|prefix| relative.starts_with(prefix))
                        || component_file(&relative),
                    "Unknown file {relative} under EFI/sbm"
                );
            }
        }
    }
    if !partial {
        for (name, _) in &receipt.files {
            let _ = stage_name(name)?;
            ensure!(
                root.join(name).is_file(),
                "Installed file {name} is missing"
            );
        }
        let bytes = fs::read(root.join(RECEIPT))?;
        ensure!(
            serde_json::from_slice::<Receipt>(&bytes)? == *receipt,
            "Install receipt changed"
        );
        let mirror = receipt_backup(&receipt.plan_id)?.join("install-receipt.json");
        if mirror.try_exists()? {
            ensure!(
                fs::read(mirror)? == bytes,
                "Install receipt differs from its recovery USB copy"
            );
        }
    }
    Ok(())
}

fn check_partition_ownership(root: &Path, receipt: &Receipt) -> Result<()> {
    if receipt.created.contains(&receipt.esp) {
        ensure!(
            fs::read_dir(root)?
                .collect::<io::Result<Vec<_>>>()?
                .iter()
                .all(|entry| entry.file_name().eq_ignore_ascii_case("EFI"))
                && fs::read_dir(root.join("EFI"))?
                    .collect::<io::Result<Vec<_>>>()?
                    .iter()
                    .all(|entry| entry.file_name().eq_ignore_ascii_case("sbm")),
            "Dedicated SBM ESP now contains other files"
        );
    }
    let expected_pair = if receipt.profile == Profile::Full {
        let uki = pe::inspect_uki(
            &fs::read(root.join(SLOT))?,
            CpuArch::X86_64,
            "Installed Recovery Linux",
        )?;
        verity::partuuids_from_roothash(&uki.roothash)
    } else {
        None
    };
    let recovery: Vec<_> = receipt
        .created
        .iter()
        .filter(|part| *part != &receipt.esp)
        .collect();
    match expected_pair {
        Some((data, hash)) => {
            ensure!(
                recovery.len() == 2
                    && recovery.iter().any(|part| part.unique_guid == data
                        && part.type_guid == core_input::root_type(CpuArch::X86_64)
                        && part.name == "root-x86-64")
                    && recovery.iter().any(|part| part.unique_guid == hash
                        && part.type_guid == core_input::verity_type(CpuArch::X86_64)
                        && part.name == "root-x86-64-verity"),
                "Recorded recovery partitions do not match the installed UKI"
            );
        }
        None => ensure!(
            receipt.profile == Profile::UefiOnly && recovery.is_empty(),
            "Unexpected recovery partitions in receipt"
        ),
    }
    Ok(())
}

fn matching_entry(esp: &gpt::GptPartition) -> Result<Option<String>> {
    let (_, entries) = firmware()?;
    let report = command("efibootmgr", &["-v"])?;
    let mut matched = Vec::new();
    for id in entries {
        if entry_matches(&report, &id, esp) {
            matched.push(id);
        }
    }
    ensure!(
        matched.len() <= 1,
        "Multiple firmware entries refer to the installed path"
    );
    Ok(matched.pop())
}

pub(super) fn recovery_record(disk: &Disk) -> Result<(Plan, PathBuf)> {
    let backup_root = Path::new(USB).join("EFI/sbm/state/install-transactions");
    let mut candidates = Vec::new();
    for entry in fs::read_dir(backup_root)? {
        let entry = entry?;
        let backup = entry.path();
        if backup.join("committed").exists() || backup.join("rolled-back").exists() {
            continue;
        }
        if let Ok(raw) = fs::read(backup.join("plan.json"))
            && let Ok(plan) = serde_json::from_slice::<Plan>(&raw)
            && plan.storage.target_disk == disk.identity
            && receipt_backup(&plan.storage.plan_id)? == backup
        {
            candidates.push((plan, backup));
        }
    }
    ensure!(
        candidates.len() == 1,
        "A single interrupted installation journal is required for rollback"
    );
    candidates
        .pop()
        .context("No interrupted installation journal found")
}

fn read_receipt(disk: &Disk, table: &gpt::Gpt) -> Result<Receipt> {
    let mut receipts = Vec::new();
    for part in table.by_type(gpt::types::esp()) {
        let path = partition_path(disk, part)?;
        if let Ok(Some(receipt)) = with_esp(&path, false, |root| {
            if !root.join(RECEIPT).try_exists()? {
                return Ok(None);
            }
            Ok(Some(serde_json::from_slice::<Receipt>(&fs::read(
                root.join(RECEIPT),
            )?)?))
        }) {
            ensure!(receipt.esp == *part, "Receipt ESP identity changed");
            receipts.push(receipt);
        }
    }
    ensure!(
        receipts.len() == 1,
        "Expected one verified internal install receipt"
    );
    receipts.pop().context("No install receipt found")
}

pub(super) fn prepare(
    disks: &[Disk],
    disk_id: &str,
    operation: Operation,
    bitlocker: bool,
) -> Result<Maintenance> {
    let _usb = usb_source(disks)?;
    let disk = select_disk(disks, disk_id)?;
    let table = gpt(disk)?;
    eligible(disk, &table)?;
    check_idle(disk)?;
    let mut receipt = if operation == Operation::Rollback {
        let (plan, _) = recovery_record(disk)?;
        let mut original = table.clone();
        original.partitions.retain(|p| !plan.created.contains(p));
        ensure!(
            original.table_sha256() == plan.storage.expected_partition_table_sha256,
            "Unrelated GPT changes prevent rollback"
        );
        receipt_for(&plan)
    } else {
        read_receipt(disk, &table)?
    };
    ensure!(
        receipt.schema == "sbm-install.live-receipt.v1"
            && receipt.loader == LOADER
            && receipt.disk == disk.identity,
        "Install receipt identity changed"
    );
    if operation == Operation::Rollback {
        receipt
            .created
            .retain(|part| table.partitions.contains(part));
    } else {
        ensure!(
            receipt
                .created
                .iter()
                .all(|part| table.partitions.contains(part)),
            "Recorded SBM partition identity changed"
        );
    }
    if let Ok(path) = partition_path(disk, &receipt.esp) {
        if operation != Operation::Rollback
            || receipt_backup(&receipt.plan_id)?
                .join("esp-directory-created")
                .is_file()
        {
            with_esp(&path, false, |root| {
                check_files(root, &receipt, operation == Operation::Rollback)
            })?;
        }
    } else {
        ensure!(operation == Operation::Rollback, "Receipt ESP is missing");
    }
    let entry = matching_entry(&receipt.esp)?;
    let (boot_order, _) = firmware()?;
    let plan_id = random_uuid()?;
    let mut summary = vec![format!(
        "{operation:?} · {} ({})",
        disk.identity.model, disk.path
    )];
    let remove_partitions = matches!(operation, Operation::RemovePartitions | Operation::Rollback);
    if operation == Operation::Repair {
        summary.push("Verify the installed loader and place its exact firmware entry first".into());
    } else {
        summary.push("Restore surviving prior BootOrder and remove the SBM firmware entry".into());
        summary.push("Remove only verified SBM files under EFI/sbm".into());
    }
    let operations = if remove_partitions {
        receipt
            .created
            .iter()
            .map(|p| {
                summary.push(format!("Remove {} ({})", p.name, p.unique_guid));
                StorageOp::DeletePartition {
                    partition_guid: p.unique_guid.to_string(),
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let plan = Maintenance {
        storage: StorageOperationPlan {
            schema_version: "1.0".into(),
            plan_id: plan_id.clone(),
            target_disk: disk.identity.clone(),
            expected_partition_table_sha256: table.table_sha256(),
            operations,
            destructive: remove_partitions,
            reversible: false,
            touched_protected_classes: Vec::new(),
            dry_run_summary: summary,
        },
        bitlocker,
        operation,
        receipt,
        boot_order,
        entry,
    };
    sync_write(
        &Path::new(RUN).join(format!("install-maintenance-{plan_id}.json")),
        &serde_json::to_vec(&plan)?,
    )?;
    Ok(plan)
}

fn restored_order(
    previous: &[String],
    current: &[String],
    ids: &[String],
    remove: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    for id in previous.iter().chain(current) {
        if remove != Some(id.as_str()) && ids.contains(id) && !out.contains(id) {
            out.push(id.clone());
        }
    }
    out
}

fn update_order(order: &[String]) -> Result<()> {
    if order.is_empty() {
        command("efibootmgr", &["--delete-bootorder"])?;
    } else {
        command("efibootmgr", &["--bootorder", &order.join(",")])?;
        ensure!(
            firmware()?.0 == order,
            "Firmware BootOrder verification failed"
        );
    }
    Ok(())
}

pub(super) fn apply(disks: &[Disk], id: &str, bitlocker: bool, ack: bool) -> Result<Value> {
    let _bootnext = runtime_lock("bootnext.lock")?;
    validated_id(id)?;
    let plan_path = Path::new(RUN).join(format!("install-maintenance-{id}.json"));
    let plan: Maintenance = serde_json::from_slice(&fs::read(&plan_path)?)?;
    ensure!(
        plan.storage.plan_id == id && plan.bitlocker == bitlocker && (!bitlocker || ack),
        "Confirmation is stale or lacks BitLocker acknowledgement"
    );
    let _usb = usb_source(disks)?;
    let disk = select_disk(disks, &plan.storage.target_disk.stable_id)?;
    let before = gpt(disk)?;
    eligible(disk, &before)?;
    check_idle(disk)?;
    ensure!(
        disk.identity == plan.storage.target_disk
            && before.table_sha256() == plan.storage.expected_partition_table_sha256,
        "Disk identity or GPT changed"
    );
    let receipt = &plan.receipt;
    let recovering = plan.operation == Operation::Rollback;
    let esp = partition_path(disk, &receipt.esp);
    let check_esp = !recovering
        || receipt_backup(&receipt.plan_id)?
            .join("esp-directory-created")
            .is_file();
    if check_esp {
        with_esp(
            esp.as_ref().map_err(|err| anyhow::anyhow!("{err:#}"))?,
            false,
            |root| {
                check_files(root, receipt, recovering)?;
                if plan.operation == Operation::RemovePartitions {
                    check_partition_ownership(root, receipt)?;
                }
                Ok(())
            },
        )?;
    }
    let entry = matching_entry(&receipt.esp)?;
    let (current, ids) = firmware()?;
    ensure!(
        current == plan.boot_order && entry == plan.entry,
        "Firmware state changed"
    );
    let backup = receipt_backup(id)?;
    fs::create_dir_all(backup.parent().context("Invalid backup path")?)?;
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
        &backup.join("firmware-before.txt"),
        command("efibootmgr", &["-v"])?.as_bytes(),
    )?;
    sync_write(
        &backup.join("maintenance.json"),
        &serde_json::to_vec(&plan)?,
    )?;
    File::open(backup.parent().context("Invalid backup path")?)?.sync_all()?;
    fs::remove_file(plan_path)?;

    if plan.operation == Operation::Repair {
        secure_boot_off()?;
        let entry = match entry {
            Some(entry) => entry,
            None => {
                command(
                    "efibootmgr",
                    &[
                        "--create-only",
                        "--disk",
                        &disk.path,
                        "--part",
                        &receipt.esp.number.to_string(),
                        "--label",
                        "Smart Boot Menu",
                        "--loader",
                        LOADER,
                    ],
                )?;
                matching_entry(&receipt.esp)?.context("Firmware failed to register SBM")?
            }
        };
        let mut order = vec![entry.clone()];
        order.extend(current.iter().filter(|id| *id != &entry).cloned());
        update_order(&order)?;
    } else {
        let order = restored_order(&receipt.prior_boot_order, &current, &ids, entry.as_deref());
        if let Some(id) = &entry
            && command("efibootmgr", &[])?.lines().any(|line| {
                line.strip_prefix("BootNext:")
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(id))
            })
        {
            command("efibootmgr", &["--delete-bootnext"])?;
        }
        update_order(&order)?;
        if let Some(entry) = &entry {
            command("efibootmgr", &["--bootnum", entry, "--delete-bootnum"])?;
        }
        if check_esp {
            with_esp(&esp?, true, |root| {
                check_files(root, receipt, recovering)?;
                if root.join("EFI/sbm").try_exists()? {
                    fs::remove_dir_all(root.join("EFI/sbm"))?;
                }
                File::open(root.join("EFI"))?.sync_all()?;
                Ok(())
            })?;
        }
        if matches!(
            plan.operation,
            Operation::RemovePartitions | Operation::Rollback
        ) && !receipt.created.is_empty()
        {
            check_idle(disk)?;
            ensure!(
                gpt(disk)?.table_sha256() == before.table_sha256(),
                "GPT changed before deleting SBM partitions"
            );
            let mut args: Vec<_> = receipt
                .created
                .iter()
                .map(|p| format!("--delete={}", p.number))
                .collect();
            args.push(disk.path.clone());
            command(
                "sgdisk",
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
            )?;
            command("partprobe", &[&disk.path])?;
            let mut expected = before;
            expected.partitions.retain(|p| !receipt.created.contains(p));
            ensure!(
                gpt(disk)?.table_sha256() == expected.table_sha256(),
                "Unexpected GPT after removing SBM partitions"
            );
        }
        if recovering {
            sync_write(&receipt_backup(&receipt.plan_id)?.join("rolled-back"), b"")?;
        }
    }
    sync_write(&backup.join("committed"), b"")?;
    Ok(json!({"message": format!("{:?} completed", plan.operation), "plan_id": id}))
}

pub(super) fn receipt_for(plan: &Plan) -> Receipt {
    Receipt {
        schema: "sbm-install.live-receipt.v1".into(),
        release_version: plan.release_version.clone(),
        plan_id: plan.storage.plan_id.clone(),
        disk: plan.storage.target_disk.clone(),
        profile: plan.profile,
        esp: plan.esp.clone(),
        created: plan.created.clone(),
        files: plan
            .artifacts
            .iter()
            .filter(|(path, _)| ![REMOTE, WIFI, SSH_HOST_KEY].contains(&path.as_str()))
            .cloned()
            .collect(),
        prior_boot_order: plan.boot_order.clone(),
        boot_number: plan.boot_number.clone(),
        loader: LOADER.into(),
    }
}
