//! Prototype A/B recovery slot update and rollback on ordinary disk image files.
//!
//! An A/B update never touches the currently active slot's UKI or root/verity
//! partitions:
//!
//! 1. Copies the incoming release's root and dm-verity partitions into
//!    unallocated GPT space (with their roothash-derived PARTUUIDs).
//! 2. Places the new UKI into the inactive slot (`slot-b` when `slot-a` is
//!    active, or `slot-a` when `slot-b` is active).
//! 3. Atomically updates `\EFI\sbm\recovery\manifest.json` so both slots are
//!    listed and `active_slot` points to the newly verified slot.
//! 4. Updates `\EFI\sbm\install.json` last so uninstall remains exact across
//!    both slots.
//!
//! Rollback verifies the previous slot's UKI digest and recomputes dm-verity
//! over its intact root+verity partitions before switching `active_slot` back.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use fatfs::{FileSystem, FsOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sbm_exec::backup::{restore, take_backup};
use sbm_exec::target::copy_range_verbatim;
use sbm_exec::{ExecError, InstallExecOptions, OpLog, TargetImage};
use sbm_media::core_input::{UKI_LIMIT, efi_path, slot_uki_path};
use sbm_media::esp::{self, fat_err};
use sbm_media::gpt::{self, GptPartition, Guid};
use sbm_media::io::{MIB, Slice, align_up, sha256_file, sha256_hex, sha256_range};
use sbm_media::lock::parse_arch;
use sbm_media::metadata::{FIXTURE_WARNING, FileRecord, paths, to_json};
use sbm_media::pe;
use sbm_media::safety::open_regular_input;
use sbm_media::verity;
use sbm_plan::esp_scan::SbmPresence;
use sbm_plan::gates::{Gate, Gates, acks, uuid_v7};
use sbm_plan::install::{
    ALIGN_SECTORS, BackupPlan, ESP_MARGIN, EspRef, MediaRef, NewPartition, TargetRef, backup_plan,
    tool_version,
};
use sbm_plan::receipt::{RECEIPT_PATH, ReceiptPartition};
use sbm_plan::{VerifiedMedia, discover};
use sbm_protocol::{RecoveryManifest, RecoverySlotDescriptor};
use sbm_types::{CpuArch, PartitionProtectionClass, StorageOp, StorageOperationPlan};

use crate::error::{ReleaseError, Result};

pub const UPDATE_PLAN_SCHEMA: &str = "sbm-install.update-plan.v1";

pub fn other_slot(active: &str) -> Option<&'static str> {
    match active {
        "slot-a" => Some("slot-b"),
        "slot-b" => Some("slot-a"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub esp: Option<String>,
    pub now_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub schema: String,
    pub plan_id: String,
    pub created_unix_ms: u64,
    pub tool: String,
    pub arch: Option<CpuArch>,
    pub current_slot: String,
    pub target_slot: String,
    pub previous_version: String,
    pub new_version: String,
    pub target: TargetRef,
    pub media: MediaRef,
    pub storage: StorageOperationPlan,
    pub new_partitions: Vec<NewPartition>,
    pub target_slot_dir: String,
    pub target_uki_path: String,
    pub target_uki_size: u64,
    pub target_uki_sha256: String,
    pub source_uki_media_path: String,
    pub updated_manifest_json: String,
    pub updated_receipt_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_active_uki: Option<FileRecord>,
    pub preserved_files: Vec<FileRecord>,
    pub backup: BackupPlan,
    pub gates: Vec<Gate>,
    pub required_acks: Vec<String>,
    pub blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    pub plan_id: String,
    pub previous_slot: String,
    pub active_slot: String,
    pub new_version: String,
    pub roothash_verified: String,
    pub partitions_added: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub previous_active_slot: String,
    pub active_slot: String,
    pub rolled_back_version: String,
    pub roothash_verified: String,
    pub marked_previous_unhealthy: bool,
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / MIB as f64)
}

fn place(disk: &sbm_plan::DiscoveredDisk, root: u64, verity: u64) -> Option<(u64, u64, u64, u64)> {
    for e in &disk.free_extents {
        let r0 = align_up(e.first_lba, ALIGN_SECTORS);
        let r1 = r0 + root - 1;
        let v0 = align_up(r1 + 1, ALIGN_SECTORS);
        let v1 = v0 + verity - 1;
        if v1 <= e.last_lba {
            return Some((r0, r1, v0, v1));
        }
    }
    None
}

fn cluster_round(bytes: u64, cluster: u64) -> u64 {
    bytes.div_ceil(cluster).max(1) * cluster
}

/// Plan an A/B slot update against an existing SBM installation on a disk image.
pub fn plan_ab_update(
    target_path: &Path,
    media: &VerifiedMedia,
    opts: &UpdateOptions,
) -> Result<UpdatePlan> {
    let disk = discover(target_path)?;
    let input = open_regular_input(target_path)?;
    let mut g = Gates::default();

    let esps: Vec<_> = disk.esps().collect();
    let chosen = match (opts.esp.as_deref(), esps.len()) {
        (Some(id), _) => {
            let f = esps
                .iter()
                .find(|p| p.partuuid.eq_ignore_ascii_case(id))
                .copied();
            if f.is_none() {
                g.block("esp-select", format!("no ESP with PARTUUID {id}"));
            }
            f
        }
        (None, 0) => {
            g.block("esp-present", "no EFI System Partition found");
            None
        }
        (None, 1) => Some(esps[0]),
        (None, n) => {
            g.block(
                "esp-select",
                format!("{n} ESPs found; choose one with --esp <PARTUUID>"),
            );
            None
        }
    };
    let esp = chosen.and_then(|p| p.esp.as_ref());
    if let Some(p) = chosen
        && p.esp.is_none()
    {
        g.block("esp-readable", format!("ESP #{} is not readable", p.number));
    }

    if !disk.table.problems.is_empty() {
        g.block("gpt-clean", disk.table.problems.join("; "));
    } else {
        g.pass("gpt-clean", "GPT headers and entries agree");
    }
    if disk.identity.read_only {
        g.block("target-writable", "the image file is read-only");
    }
    if disk
        .partitions
        .iter()
        .any(|p| p.protection == PartitionProtectionClass::ProtectedAppleSystem)
    {
        g.block("apple", "Apple-protected layout; delegated to sbm-as");
    } else {
        g.pass("apple", "no Apple-protected partitions");
    }

    let receipt = match esp.map(|e| &e.sbm) {
        Some(SbmPresence::Installed { receipt }) => {
            g.pass(
                "sbm-installed",
                format!(
                    "SBM {} installed (plan {})",
                    receipt.release_version, receipt.plan_id
                ),
            );
            Some(receipt.as_ref().clone())
        }
        _ => {
            g.block(
                "sbm-installed",
                "SBM is not installed with a valid receipt on this ESP",
            );
            None
        }
    };

    let current_manifest: Option<RecoveryManifest> = match chosen {
        Some(p) => match esp::read_file(
            &input.file,
            p.first_lba * gpt::SECTOR,
            p.size_bytes,
            paths::RECOVERY_MANIFEST,
            1 << 20,
            "ESP",
        )? {
            Some(bytes) => match serde_json::from_slice::<RecoveryManifest>(&bytes) {
                Ok(m) => Some(m),
                Err(e) => {
                    g.block(
                        "recovery-manifest",
                        format!("cannot parse manifest.json: {e}"),
                    );
                    None
                }
            },
            None => {
                g.block(
                    "recovery-manifest",
                    "ESP lacks EFI/sbm/recovery/manifest.json",
                );
                None
            }
        },
        None => None,
    };

    let current_slot = current_manifest
        .as_ref()
        .map(|m| m.active_slot.clone())
        .unwrap_or_default();
    let target_slot = match other_slot(&current_slot) {
        Some(s) => {
            g.pass(
                "ab-slot",
                format!("active slot is {current_slot}; staging update into {s}"),
            );
            s.to_string()
        }
        None => {
            if current_manifest.is_some() {
                g.block(
                    "ab-slot",
                    format!("unexpected active_slot {current_slot:?}; expected slot-a or slot-b"),
                );
            }
            String::new()
        }
    };

    let arch = receipt.as_ref().and_then(|r| parse_arch(&r.arch));
    let payload = arch.and_then(|a| media.arch(a));
    if let Some(a) = arch
        && payload.is_none()
    {
        g.block("media-arch", format!("medium has no {a:?} payload"));
    }

    if media.fixture {
        g.warn_ack(
            "fixture-media",
            media
                .warning
                .clone()
                .unwrap_or_else(|| FIXTURE_WARNING.into()),
            acks::FIXTURE,
        );
    } else {
        g.pass(
            "fixture-media",
            format!("release candidate {}", media.candidate),
        );
    }

    let mut new_partitions = Vec::new();
    let mut operations = Vec::new();
    let mut receipt_new_parts = Vec::new();
    if let Some(p) = payload {
        let mut collides = false;
        for src in [&p.root, &p.verity] {
            if disk.partition(&src.partuuid).is_some() {
                collides = true;
                g.block(
                    "same-payload",
                    format!(
                        "partition {} is already on this disk (same payload already installed)",
                        src.partuuid
                    ),
                );
            }
        }
        let free_nums: Vec<u32> = (1..=disk.gpt.entry_count)
            .filter(|n| !disk.gpt.partitions.iter().any(|q| q.number == *n))
            .take(2)
            .collect();
        if free_nums.len() < 2 {
            g.block("gpt-slots", "fewer than two free GPT entries");
        }
        let extent = place(&disk, p.root.sectors, p.verity.sectors);
        if extent.is_none() {
            g.block(
                "disk-space",
                "no unallocated extent fits the new slot's root + verity partitions while keeping the active slot intact",
            );
        }
        if !collides
            && free_nums.len() == 2
            && let Some((r0, r1, v0, v1)) = extent
        {
            g.pass(
                "disk-space",
                format!(
                    "new slot partitions placed at LBA {r0}-{v1}; active slot kept for rollback"
                ),
            );
            for (src, first, last, number) in [
                (&p.root, r0, r1, free_nums[0]),
                (&p.verity, v0, v1, free_nums[1]),
            ] {
                let op_index = operations.len();
                operations.push(StorageOp::CreatePartition {
                    start_lba: first,
                    end_lba: last,
                    type_guid: src.type_guid.clone(),
                    label: Some(src.name.clone()),
                });
                operations.push(StorageOp::WriteImage {
                    partition_guid: src.partuuid.clone(),
                    artifact_sha256: src.sha256.clone(),
                });
                new_partitions.push(NewPartition {
                    role: src.role.clone(),
                    op_index,
                    number,
                    name: src.name.clone(),
                    type_guid: src.type_guid.clone(),
                    partuuid: src.partuuid.clone(),
                    first_lba: first,
                    last_lba: last,
                    attributes: src.attributes,
                    source_first_lba: src.first_lba,
                    sectors: src.sectors,
                    sha256: src.sha256.clone(),
                });
                receipt_new_parts.push(ReceiptPartition {
                    role: format!("{target_slot}-{}", src.role),
                    number,
                    partuuid: src.partuuid.clone(),
                    type_guid: src.type_guid.clone(),
                    first_lba: first,
                    last_lba: last,
                    sha256: src.sha256.clone(),
                });
            }
        }
    }

    let target_slot_dir = if !target_slot.is_empty() {
        format!("EFI/sbm/recovery/{target_slot}")
    } else {
        String::new()
    };
    let target_uki_path = match (arch, target_slot.is_empty()) {
        (Some(a), false) => slot_uki_path(&target_slot, a),
        _ => String::new(),
    };

    if let (Some(e), Some(p)) = (esp, payload) {
        let cluster = u64::from(e.cluster_size.max(512));
        // Account for overwriting an older inactive slot UKI if one already existed.
        let reclaimed = e
            .file(&target_uki_path)
            .map(|f| cluster_round(f.size, cluster))
            .unwrap_or(0);
        let needed = cluster_round(p.uki.size, cluster) + 2 * cluster + ESP_MARGIN;
        if e.free_bytes.saturating_add(reclaimed) < needed {
            g.block(
                "esp-space",
                format!(
                    "ESP has {} free, needs {} for {} UKI plus margin",
                    mib(e.free_bytes),
                    mib(needed),
                    target_slot
                ),
            );
        } else {
            g.pass(
                "esp-space",
                format!(
                    "ESP has {} free, {} needed for {target_slot}",
                    mib(e.free_bytes),
                    mib(needed)
                ),
            );
        }
    }

    let esp_fp = esp.map(|e| e.fingerprint.clone()).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(UPDATE_PLAN_SCHEMA.as_bytes());
    h.update(disk.table.table_sha256.as_bytes());
    h.update(esp_fp.as_bytes());
    h.update(media.sha256.as_bytes());
    h.update(target_slot.as_bytes());
    let plan_id = uuid_v7(opts.now_unix_ms, &h.finalize());

    let (updated_manifest_json, updated_receipt_json, preserved_active_uki) =
        match (current_manifest.as_ref(), receipt.as_ref(), payload, esp) {
            (Some(cm), Some(r), Some(p), Some(e)) if !target_slot.is_empty() => {
                let mut slots: Vec<RecoverySlotDescriptor> = cm
                    .slots
                    .iter()
                    .filter(|s| s.slot_name != target_slot)
                    .cloned()
                    .collect();
                slots.push(RecoverySlotDescriptor {
                    slot_name: target_slot.clone(),
                    uki_efi_path: efi_path(&target_uki_path),
                    sha256: p.uki.sha256.clone(),
                    version: p.descriptor.version.clone(),
                    healthy: true,
                });
                slots.sort_by(|a, b| a.slot_name.cmp(&b.slot_name));
                let next_manifest = RecoveryManifest {
                    schema_version: sbm_types::SCHEMA_VERSION_V1.into(),
                    active_slot: target_slot.clone(),
                    slots,
                };
                let manifest_text = String::from_utf8(to_json(&next_manifest)?)
                    .map_err(|e| ReleaseError::Update(e.to_string()))?;

                let mut next_receipt = r.clone();
                next_receipt.plan_id = plan_id.clone();
                next_receipt.release_version = media.release_version.clone();
                next_receipt.candidate = media.candidate.clone();
                next_receipt.fixture = media.fixture;
                next_receipt.media_sha256 = media.sha256.clone();
                // Update or append target_uki_path and manifest.json in receipt.files.
                let upsert = |files: &mut Vec<FileRecord>, rec: FileRecord| {
                    if let Some(existing) = files
                        .iter_mut()
                        .find(|f| f.path.eq_ignore_ascii_case(&rec.path))
                    {
                        *existing = rec;
                    } else {
                        files.push(rec);
                    }
                };
                upsert(
                    &mut next_receipt.files,
                    FileRecord {
                        path: target_uki_path.clone(),
                        size: p.uki.size,
                        sha256: p.uki.sha256.clone(),
                    },
                );
                upsert(
                    &mut next_receipt.files,
                    FileRecord {
                        path: paths::RECOVERY_MANIFEST.into(),
                        size: manifest_text.len() as u64,
                        sha256: sha256_hex(manifest_text.as_bytes()),
                    },
                );
                if !next_receipt
                    .dirs
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&target_slot_dir))
                {
                    next_receipt.dirs.push(target_slot_dir.clone());
                }
                next_receipt.partitions.extend(receipt_new_parts);
                let receipt_text = String::from_utf8(to_json(&next_receipt)?)
                    .map_err(|e| ReleaseError::Update(e.to_string()))?;

                let active_uki_path = arch
                    .map(|a| slot_uki_path(&current_slot, a))
                    .unwrap_or_default();
                let preserved_active = e.file(&active_uki_path).cloned();
                (manifest_text, receipt_text, preserved_active)
            }
            _ => (String::new(), String::new(), None),
        };

    let preserved_files: Vec<FileRecord> = esp
        .map(|e| {
            e.files
                .iter()
                .filter(|f| {
                    !f.path.eq_ignore_ascii_case(paths::RECOVERY_MANIFEST)
                        && !f.path.eq_ignore_ascii_case(RECEIPT_PATH)
                        && !f.path.eq_ignore_ascii_case(&target_uki_path)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let backup = backup_plan(&disk, chosen);
    let touched: Vec<PartitionProtectionClass> = chosen
        .map(|p| p.protection)
        .filter(|c| *c != PartitionProtectionClass::Normal)
        .into_iter()
        .collect();
    let mut storage = StorageOperationPlan {
        schema_version: sbm_types::SCHEMA_VERSION_V1.into(),
        plan_id: plan_id.clone(),
        target_disk: disk.identity.clone(),
        expected_partition_table_sha256: disk.table.table_sha256.clone(),
        operations,
        destructive: false,
        reversible: true,
        touched_protected_classes: touched,
        dry_run_summary: Vec::new(),
    };
    if storage.blocks_by_default_safety() {
        g.block(
            "protected-classes",
            "plan would touch a protected partition class",
        );
    }

    let blocked = g.blocked();
    let required_acks = g.required_acks();
    let mut summary = vec![
        format!(
            "A/B update: {} -> {} ({} -> {})",
            current_slot,
            target_slot,
            receipt
                .as_ref()
                .map(|r| r.release_version.as_str())
                .unwrap_or("?"),
            media.release_version
        ),
        format!("keep {current_slot} UKI and partitions intact for instant rollback"),
    ];
    summary.extend(g.summary());
    summary.push(if blocked {
        "RESULT: blocked".into()
    } else {
        format!("RESULT: executable with --confirm {plan_id}")
    });
    storage.dry_run_summary = summary;

    Ok(UpdatePlan {
        schema: UPDATE_PLAN_SCHEMA.into(),
        plan_id,
        created_unix_ms: opts.now_unix_ms,
        tool: tool_version(),
        arch,
        current_slot,
        target_slot,
        previous_version: receipt.map(|r| r.release_version).unwrap_or_default(),
        new_version: media.release_version.clone(),
        target: TargetRef {
            identity: disk.identity.clone(),
            table_sha256: disk.table.table_sha256.clone(),
            total_sectors: disk.table.total_sectors,
            esp: chosen.zip(esp).map(|(p, e)| EspRef {
                number: p.number,
                partuuid: p.partuuid.clone(),
                first_lba: p.first_lba,
                last_lba: p.last_lba,
                fat_type: e.fat_type.clone(),
                cluster_size: e.cluster_size,
                fingerprint: e.fingerprint.clone(),
            }),
        },
        media: MediaRef {
            filename: media.filename.clone(),
            size_bytes: media.size_bytes,
            sha256: media.sha256.clone(),
            candidate: media.candidate.clone(),
            release_version: media.release_version.clone(),
            fixture: media.fixture,
        },
        storage,
        new_partitions,
        target_slot_dir,
        target_uki_path,
        target_uki_size: payload.map(|p| p.uki.size).unwrap_or(0),
        target_uki_sha256: payload.map(|p| p.uki.sha256.clone()).unwrap_or_default(),
        source_uki_media_path: payload
            .map(|p| p.uki.media_path.clone())
            .unwrap_or_default(),
        updated_manifest_json,
        updated_receipt_json,
        preserved_active_uki,
        preserved_files,
        backup,
        gates: g.0,
        required_acks,
        blocked,
    })
}

fn write_or_replace_fat<T: fatfs::ReadWriteSeek>(
    root: &fatfs::Dir<'_, T>,
    path: &str,
    bytes: &[u8],
) -> Result<()> {
    let mut f = root
        .create_file(path)
        .map_err(|e| ReleaseError::Update(format!("create {path}: {e}")))?;
    f.truncate()
        .map_err(|e| ReleaseError::Update(format!("truncate {path}: {e}")))?;
    f.write_all(bytes)
        .map_err(|e| ReleaseError::Update(format!("write {path}: {e}")))?;
    f.flush()
        .map_err(|e| ReleaseError::Update(format!("flush {path}: {e}")))?;
    Ok(())
}

/// Execute an [`UpdatePlan`] against an ordinary disk image file with backup,
/// fsynced operation log, dm-verity post-verification, and automatic rollback.
pub fn execute_ab_update(
    plan: &UpdatePlan,
    media_path: &Path,
    target_path: &Path,
    opts: &InstallExecOptions<'_>,
) -> Result<UpdateReport> {
    if plan.schema != UPDATE_PLAN_SCHEMA {
        return Err(ReleaseError::Update(format!(
            "unexpected schema {}",
            plan.schema
        )));
    }
    if plan.blocked {
        return Err(ReleaseError::Update(format!(
            "update plan {} is blocked",
            plan.plan_id
        )));
    }
    if opts.confirm != plan.plan_id {
        return Err(ReleaseError::Update(format!(
            "--confirm {} does not match plan_id {}",
            opts.confirm, plan.plan_id
        )));
    }
    let given: BTreeSet<&str> = opts.acks.iter().map(String::as_str).collect();
    for req in &plan.required_acks {
        if !given.contains(req.as_str()) {
            return Err(ReleaseError::Update(format!(
                "missing required --ack {req}"
            )));
        }
    }

    let media = open_regular_input(media_path)?;
    if media.size != plan.media.size_bytes
        || sha256_file(&media.file).map_err(|e| ReleaseError::io(media_path, e))?
            != plan.media.sha256
    {
        return Err(ReleaseError::Update(
            "media digest or size does not match plan".into(),
        ));
    }
    let media_gpt = gpt::read_gpt_strict(&media.file, media.size, "media")?;
    let media_esp = media_gpt
        .partitions
        .first()
        .ok_or_else(|| ReleaseError::Update("media has no ESP".into()))?;

    let target = TargetImage::open(target_path)?;
    if target.same_file_as(&media.file, media_path)? {
        return Err(ReleaseError::Update(
            "target and media alias the same file".into(),
        ));
    }

    let disk = discover(target_path)?;
    let plan_esp = plan
        .target
        .esp
        .as_ref()
        .ok_or_else(|| ReleaseError::Update("plan has no ESP".into()))?;
    let cur_esp = disk
        .partition(&plan_esp.partuuid)
        .and_then(|p| p.esp.as_ref())
        .ok_or_else(|| ReleaseError::Update("target ESP vanished".into()))?;
    if disk.table.table_sha256 != plan.target.table_sha256
        || cur_esp.fingerprint != plan_esp.fingerprint
    {
        return Err(ReleaseError::Update(
            "target changed since update planning".into(),
        ));
    }

    let mut log = OpLog::open(opts.log_path, &plan.plan_id, "ab-update")?;
    take_backup(
        &target,
        &plan.plan_id,
        &disk.identity.stable_id,
        &disk.table.table_sha256,
        Some(&plan_esp.partuuid),
        Some(&plan_esp.fingerprint),
        &plan.backup,
        opts.backup_dir,
        &mut log,
    )?;

    let res = apply_ab_update(
        plan,
        &media.file,
        media_esp,
        &target,
        target_path,
        &disk,
        opts,
        &mut log,
    );
    match res {
        Ok(r) => {
            log.record(
                "ab-update",
                "ok",
                format!("switched active_slot to {}", r.active_slot),
            )?;
            Ok(r)
        }
        Err(err) => {
            let _ = log.record(
                "rollback",
                "start",
                format!("rolling back after error: {err}"),
            );
            drop(target);
            match restore(target_path, opts.backup_dir, Some(&mut log)) {
                Ok(_) => {
                    let _ = log.record("rollback", "ok", "automatic rollback verified");
                    Err(err)
                }
                Err(rb) => Err(ReleaseError::Exec(ExecError::RollbackFailed {
                    cause: err.to_string(),
                    rollback: rb.to_string(),
                })),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_ab_update(
    plan: &UpdatePlan,
    media_file: &std::fs::File,
    media_esp: &GptPartition,
    target: &TargetImage,
    target_path: &Path,
    disk: &sbm_plan::DiscoveredDisk,
    opts: &InstallExecOptions<'_>,
    log: &mut OpLog,
) -> Result<UpdateReport> {
    // 1. Copy new slot partitions into unallocated space and verify SHA-256.
    for np in &plan.new_partitions {
        let len = np.sectors * gpt::SECTOR;
        copy_range_verbatim(
            media_file,
            np.source_first_lba * gpt::SECTOR,
            &target.file,
            np.first_lba * gpt::SECTOR,
            len,
        )
        .map_err(|e| ReleaseError::io(&target.path, e))?;
        target
            .file
            .sync_data()
            .map_err(|e| ReleaseError::io(&target.path, e))?;
        let actual = sha256_range(&target.file, np.first_lba * gpt::SECTOR, len)
            .map_err(|e| ReleaseError::io(&target.path, e))?;
        if actual != np.sha256 {
            return Err(ReleaseError::Update(format!(
                "new {} partition digest mismatch",
                np.role
            )));
        }
        log.record(
            "copy-partition",
            "ok",
            format!("{} #{}", np.role, np.number),
        )?;
    }

    // 2. Append new GPT entries (active slot entries stay untouched).
    let mut updated_parts = disk.gpt.partitions.clone();
    for np in &plan.new_partitions {
        updated_parts.push(GptPartition {
            number: np.number,
            type_guid: np.type_guid.parse::<Guid>().map_err(ReleaseError::Update)?,
            unique_guid: np.partuuid.parse::<Guid>().map_err(ReleaseError::Update)?,
            first_lba: np.first_lba,
            last_lba: np.last_lba,
            attributes: np.attributes,
            name: np.name.clone(),
        });
    }
    gpt::rewrite_entries(&target.file, target.size, &updated_parts, "target")?;
    log.record("gpt-rewrite", "ok", "new slot partitions added to GPT")?;

    // 3. Load and verify the incoming UKI from media ESP before mounting target ESP.
    let uki_bytes = esp::read_file(
        media_file,
        media_esp.offset(),
        media_esp.size(),
        &plan.source_uki_media_path,
        UKI_LIMIT,
        "media ESP",
    )?
    .ok_or_else(|| ReleaseError::Update("media lacks UKI".into()))?;
    if uki_bytes.len() as u64 != plan.target_uki_size
        || sha256_hex(&uki_bytes) != plan.target_uki_sha256
    {
        return Err(ReleaseError::Update("incoming UKI digest mismatch".into()));
    }

    // 4. Write new slot UKI, switch manifest.json, and update install.json last.
    let plan_esp = plan
        .target
        .esp
        .as_ref()
        .ok_or_else(|| ReleaseError::Update("plan has no ESP".into()))?;
    let esp_offset = plan_esp.first_lba * gpt::SECTOR;
    let esp_len = (plan_esp.last_lba - plan_esp.first_lba + 1) * gpt::SECTOR;
    let unix_time = opts
        .unix_time
        .unwrap_or((plan.created_unix_ms / 1000) as i64);

    {
        let fs_opts = FsOptions::new()
            .update_accessed_date(false)
            .time_provider(esp::time_provider(unix_time));
        let fs = FileSystem::new(Slice::writable(&target.file, esp_offset, esp_len), fs_opts)
            .map_err(|e| ReleaseError::Media(fat_err("target ESP", format!("mount: {e}"))))?;
        let res: Result<()> = (|| {
            let root = fs.root_dir();
            if root.open_dir(&plan.target_slot_dir).is_err() {
                root.create_dir(&plan.target_slot_dir).map_err(|e| {
                    ReleaseError::Update(format!("mkdir {}: {e}", plan.target_slot_dir))
                })?;
            }
            write_or_replace_fat(&root, &plan.target_uki_path, &uki_bytes)?;
            log.record(
                "esp-write",
                "ok",
                format!("staged {}", plan.target_uki_path),
            )?;
            write_or_replace_fat(
                &root,
                paths::RECOVERY_MANIFEST,
                plan.updated_manifest_json.as_bytes(),
            )?;
            log.record(
                "esp-write",
                "ok",
                format!("switched active_slot to {}", plan.target_slot),
            )?;
            write_or_replace_fat(&root, RECEIPT_PATH, plan.updated_receipt_json.as_bytes())?;
            log.record("esp-write", "ok", "updated install.json receipt")?;
            Ok(())
        })();
        let unmount = fs
            .unmount()
            .map_err(|e| ReleaseError::Media(fat_err("target ESP", format!("unmount: {e}"))));
        target
            .file
            .sync_all()
            .map_err(|e| ReleaseError::io(&target.path, e))?;
        res?;
        unmount?;
    }

    // 5. Post-verify: preserved files + active slot intact + new slot dm-verity verified.
    let after = discover(target_path)?;
    let esp_after = after
        .partition(&plan_esp.partuuid)
        .and_then(|p| p.esp.as_ref())
        .ok_or_else(|| ReleaseError::Update("ESP unreadable after update".into()))?;
    for pf in &plan.preserved_files {
        let cur = esp_after
            .file(&pf.path)
            .ok_or_else(|| ReleaseError::Update(format!("preserved file {} missing", pf.path)))?;
        if cur.size != pf.size || cur.sha256 != pf.sha256 {
            return Err(ReleaseError::Update(format!(
                "preserved file {} changed",
                pf.path
            )));
        }
    }
    let arch = plan
        .arch
        .ok_or_else(|| ReleaseError::Update("plan missing arch".into()))?;
    let uki_check = esp::read_file(
        &target.file,
        esp_offset,
        esp_len,
        &plan.target_uki_path,
        UKI_LIMIT,
        "target ESP",
    )?
    .ok_or_else(|| ReleaseError::Update("new slot UKI missing".into()))?;
    let uki_info = pe::inspect_uki(&uki_check, arch, &plan.target_uki_path)?;
    let (root_guid, verity_guid) =
        verity::partuuids_from_roothash(&uki_info.roothash).ok_or_else(|| {
            ReleaseError::Update("could not derive PARTUUIDs from UKI roothash".into())
        })?;
    let rp = after
        .gpt
        .partitions
        .iter()
        .find(|p| p.unique_guid == root_guid)
        .ok_or_else(|| ReleaseError::Update("new root partition missing".into()))?;
    let vp = after
        .gpt
        .partitions
        .iter()
        .find(|p| p.unique_guid == verity_guid)
        .ok_or_else(|| ReleaseError::Update("new verity partition missing".into()))?;
    let vr = verity::verify(
        &target.file,
        rp.offset(),
        rp.size(),
        &target.file,
        vp.offset(),
        vp.size(),
        "updated slot root/verity",
    )?;
    if vr.root_hash != uki_info.roothash {
        return Err(ReleaseError::Update(
            "verity roothash mismatch after update".into(),
        ));
    }

    Ok(UpdateReport {
        plan_id: plan.plan_id.clone(),
        previous_slot: plan.current_slot.clone(),
        active_slot: plan.target_slot.clone(),
        new_version: plan.new_version.clone(),
        roothash_verified: vr.root_hash,
        partitions_added: plan.new_partitions.len(),
    })
}

/// Roll back `active_slot` in `\EFI\sbm\recovery\manifest.json` to `target_slot`
/// after verifying that `target_slot`'s UKI and dm-verity partitions are intact.
#[allow(clippy::too_many_arguments)]
pub fn execute_ab_rollback(
    target_path: &Path,
    target_slot: &str,
    mark_previous_unhealthy: bool,
    esp_partuuid: Option<&str>,
    backup_dir: &Path,
    log_path: &Path,
    unix_time: i64,
) -> Result<RollbackReport> {
    if target_slot != "slot-a" && target_slot != "slot-b" {
        return Err(ReleaseError::Rollback(format!(
            "target slot must be slot-a or slot-b, got {target_slot:?}"
        )));
    }
    let disk = discover(target_path)?;
    let target = TargetImage::open(target_path)?;

    let esps: Vec<_> = disk.esps().collect();
    let chosen = match (esp_partuuid, esps.len()) {
        (Some(id), _) => esps
            .into_iter()
            .find(|p| p.partuuid.eq_ignore_ascii_case(id))
            .ok_or_else(|| ReleaseError::Rollback(format!("no ESP {id}")))?,
        (None, 1) => esps[0],
        _ => {
            return Err(ReleaseError::Rollback(
                "specify --esp when 0 or >1 ESPs exist".into(),
            ));
        }
    };
    let esp_info = chosen
        .esp
        .as_ref()
        .ok_or_else(|| ReleaseError::Rollback("ESP not readable".into()))?;
    let mut receipt = match &esp_info.sbm {
        SbmPresence::Installed { receipt } => receipt.as_ref().clone(),
        _ => {
            return Err(ReleaseError::Rollback(
                "SBM is not installed with a valid receipt".into(),
            ));
        }
    };
    let arch = parse_arch(&receipt.arch)
        .ok_or_else(|| ReleaseError::Rollback(format!("unsupported arch {}", receipt.arch)))?;

    let esp_offset = chosen.first_lba * gpt::SECTOR;
    let esp_len = chosen.size_bytes;
    let manifest_bytes = esp::read_file(
        &target.file,
        esp_offset,
        esp_len,
        paths::RECOVERY_MANIFEST,
        1 << 20,
        "ESP",
    )?
    .ok_or_else(|| ReleaseError::Rollback("missing recovery manifest".into()))?;
    let mut manifest: RecoveryManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.active_slot == target_slot {
        return Err(ReleaseError::Rollback(format!(
            "{target_slot} is already the active slot"
        )));
    }
    let previous_active_slot = manifest.active_slot.clone();

    let desc = manifest
        .slots
        .iter()
        .find(|s| s.slot_name == target_slot)
        .cloned()
        .ok_or_else(|| ReleaseError::Rollback(format!("manifest has no slot {target_slot}")))?;
    if !desc.healthy {
        return Err(ReleaseError::Rollback(format!(
            "slot {target_slot} is marked unhealthy; refusing to roll back to an unhealthy slot"
        )));
    }

    // Verify target slot UKI + dm-verity partitions BEFORE switching.
    let uki_rel = slot_uki_path(target_slot, arch);
    let uki_bytes = esp::read_file(
        &target.file,
        esp_offset,
        esp_len,
        &uki_rel,
        UKI_LIMIT,
        "ESP",
    )?
    .ok_or_else(|| ReleaseError::Rollback(format!("rollback UKI {uki_rel} missing")))?;
    if !sha256_hex(&uki_bytes).eq_ignore_ascii_case(&desc.sha256) {
        return Err(ReleaseError::Rollback(format!(
            "rollback UKI {uki_rel} sha256 does not match manifest"
        )));
    }
    let uki_info = pe::inspect_uki(&uki_bytes, arch, &uki_rel)?;
    let (root_guid, verity_guid) =
        verity::partuuids_from_roothash(&uki_info.roothash).ok_or_else(|| {
            ReleaseError::Rollback("could not derive PARTUUIDs from rollback UKI".into())
        })?;
    let rp = disk
        .gpt
        .partitions
        .iter()
        .find(|p| p.unique_guid == root_guid)
        .ok_or_else(|| {
            ReleaseError::Rollback(format!("rollback root partition {root_guid} missing"))
        })?;
    let vp = disk
        .gpt
        .partitions
        .iter()
        .find(|p| p.unique_guid == verity_guid)
        .ok_or_else(|| {
            ReleaseError::Rollback(format!("rollback verity partition {verity_guid} missing"))
        })?;
    let vr = verity::verify(
        &target.file,
        rp.offset(),
        rp.size(),
        &target.file,
        vp.offset(),
        vp.size(),
        "rollback root/verity",
    )?;
    if vr.root_hash != uki_info.roothash {
        return Err(ReleaseError::Rollback(
            "rollback dm-verity verification failed".into(),
        ));
    }

    // Prepare updated manifest and receipt.
    if mark_previous_unhealthy {
        for slot in &mut manifest.slots {
            if slot.slot_name == previous_active_slot {
                slot.healthy = false;
            }
        }
    }
    manifest.active_slot = target_slot.into();
    let manifest_text = String::from_utf8(to_json(&manifest)?)
        .map_err(|e| ReleaseError::Rollback(e.to_string()))?;
    if let Some(rec) = receipt
        .files
        .iter_mut()
        .find(|f| f.path.eq_ignore_ascii_case(paths::RECOVERY_MANIFEST))
    {
        rec.size = manifest_text.len() as u64;
        rec.sha256 = sha256_hex(manifest_text.as_bytes());
    }
    let receipt_text =
        String::from_utf8(to_json(&receipt)?).map_err(|e| ReleaseError::Rollback(e.to_string()))?;

    let backup = backup_plan(&disk, Some(chosen));
    let mut log = OpLog::open(log_path, &receipt.plan_id, "ab-rollback")?;
    take_backup(
        &target,
        &receipt.plan_id,
        &disk.identity.stable_id,
        &disk.table.table_sha256,
        Some(&chosen.partuuid),
        Some(&esp_info.fingerprint),
        &backup,
        backup_dir,
        &mut log,
    )?;

    {
        let fs_opts = FsOptions::new()
            .update_accessed_date(false)
            .time_provider(esp::time_provider(unix_time));
        let fs = FileSystem::new(Slice::writable(&target.file, esp_offset, esp_len), fs_opts)
            .map_err(|e| ReleaseError::Media(fat_err("target ESP", format!("mount: {e}"))))?;
        let res: Result<()> = (|| {
            let root = fs.root_dir();
            write_or_replace_fat(&root, paths::RECOVERY_MANIFEST, manifest_text.as_bytes())?;
            write_or_replace_fat(&root, RECEIPT_PATH, receipt_text.as_bytes())?;
            Ok(())
        })();
        let unmount = fs
            .unmount()
            .map_err(|e| ReleaseError::Media(fat_err("target ESP", format!("unmount: {e}"))));
        target
            .file
            .sync_all()
            .map_err(|e| ReleaseError::io(&target.path, e))?;
        res?;
        unmount?;
    }

    log.record(
        "ab-rollback",
        "ok",
        format!("rolled back active_slot {previous_active_slot} -> {target_slot}"),
    )?;

    Ok(RollbackReport {
        previous_active_slot,
        active_slot: target_slot.into(),
        rolled_back_version: desc.version,
        roothash_verified: vr.root_hash,
        marked_previous_unhealthy: mark_previous_unhealthy,
    })
}
