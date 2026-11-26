//! Uninstall planning: remove only the files, directories and GPT partitions
//! recorded in `\EFI\sbm\install.json` (plus SBM runtime state/handoff files),
//! while refusing to touch anything unknown or modified.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sbm_media::gpt::{self, MbrKind};
use sbm_media::io::MIB;
use sbm_media::metadata::FileRecord;
use sbm_types::{PartitionProtectionClass, StorageOp, StorageOperationPlan};

use crate::discover::{DiscoveredDisk, DiscoveredPartition};
use crate::esp_scan::{EspInspection, SbmPresence, under};
use crate::gates::{Gate, Gates, acks, uuid_v7};
use crate::install::{
    BackupPlan, EspRef, PreservedPartition, TargetRef, backup_plan, tool_version,
};
use crate::receipt::{InstallReceipt, RECEIPT_PATH, RUNTIME_DIRS};

pub const UNINSTALL_PLAN_SCHEMA: &str = "sbm-install.uninstall-plan.v1";

#[derive(Debug, Clone, Default)]
pub struct UninstallOptions {
    /// PARTUUID of the ESP to uninstall from when there is more than one.
    pub esp: Option<String>,
    pub now_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum UninstallEspOp {
    RemoveFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
        reason: String,
    },
    RmdirIfEmpty {
        path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedPartition {
    pub role: String,
    pub number: u32,
    pub partuuid: String,
    pub type_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallPlan {
    pub schema: String,
    pub plan_id: String,
    pub created_unix_ms: u64,
    pub tool: String,
    pub target: TargetRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_version: Option<String>,
    pub storage: StorageOperationPlan,
    pub removed_partitions: Vec<RemovedPartition>,
    pub esp_ops: Vec<UninstallEspOp>,
    pub preserved_files: Vec<FileRecord>,
    pub preserved_partitions: Vec<PreservedPartition>,
    pub backup: BackupPlan,
    pub gates: Vec<Gate>,
    pub required_acks: Vec<String>,
    pub blocked: bool,
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / MIB as f64)
}

fn choose_esp<'a>(
    disk: &'a DiscoveredDisk,
    wanted: Option<&str>,
    g: &mut Gates,
) -> Option<&'a DiscoveredPartition> {
    let esps: Vec<&DiscoveredPartition> = disk.esps().collect();
    let chosen = match (wanted, esps.len()) {
        (Some(id), _) => {
            let found = esps
                .iter()
                .find(|p| p.partuuid.eq_ignore_ascii_case(id))
                .copied();
            if found.is_none() {
                g.block("esp-select", format!("no ESP with PARTUUID {id}"));
            }
            found
        }
        (None, 0) => {
            g.block("esp-present", "no EFI System Partition found");
            None
        }
        (None, 1) => Some(esps[0]),
        (None, n) => {
            // If exactly one ESP has an SBM install receipt, still require --esp
            // to stay unambiguous, matching install planning.
            g.block(
                "esp-select",
                format!(
                    "{n} ESPs found ({}); choose one with --esp <PARTUUID>",
                    esps.iter()
                        .map(|p| format!("#{} {}", p.number, p.partuuid))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            None
        }
    };
    if let Some(p) = chosen {
        g.pass("esp-present", format!("ESP #{} {}", p.number, p.partuuid));
    }
    chosen
}

fn is_runtime_path(path: &str) -> bool {
    RUNTIME_DIRS.iter().any(|dir| under(path, dir))
}

fn plan_esp_removals(
    esp: &EspInspection,
    receipt: &InstallReceipt,
    g: &mut Gates,
) -> (Vec<UninstallEspOp>, BTreeSet<String>) {
    let mut ops = Vec::new();
    let mut removed_lower = BTreeSet::new();

    // 1. Receipt-recorded files: remove only if their SHA-256 still matches.
    let mut receipt_lower = BTreeSet::new();
    for rec in &receipt.files {
        receipt_lower.insert(rec.path.to_ascii_lowercase());
        match esp.file(&rec.path) {
            Some(actual) if actual.sha256.eq_ignore_ascii_case(&rec.sha256) => {
                removed_lower.insert(actual.path.to_ascii_lowercase());
                ops.push(UninstallEspOp::RemoveFile {
                    path: actual.path.clone(),
                    expected_sha256: Some(rec.sha256.clone()),
                    reason: "install-receipt".into(),
                });
            }
            Some(actual) => {
                g.block(
                    "esp-modified-file",
                    format!(
                        "{} has sha256 {}, expected {} from receipt; refusing to delete a modified file",
                        actual.path, actual.sha256, rec.sha256
                    ),
                );
            }
            None => {
                g.warn(
                    "esp-missing-file",
                    format!("{} from receipt is already absent from the ESP", rec.path),
                );
            }
        }
    }

    // 2. Runtime files under EFI/sbm/state and EFI/sbm/handoff, plus audit for
    //    any unknown files under EFI/sbm.
    let receipt_path_lower = RECEIPT_PATH.to_ascii_lowercase();
    let mut unknown = Vec::new();
    for f in &esp.files {
        let lower = f.path.to_ascii_lowercase();
        if !under(&f.path, "EFI/sbm") {
            continue;
        }
        if lower == receipt_path_lower || receipt_lower.contains(&lower) {
            continue;
        }
        if is_runtime_path(&f.path) {
            removed_lower.insert(lower);
            ops.push(UninstallEspOp::RemoveFile {
                path: f.path.clone(),
                expected_sha256: Some(f.sha256.clone()),
                reason: "sbm-runtime".into(),
            });
        } else {
            unknown.push(f.path.clone());
        }
    }
    if unknown.is_empty() {
        g.pass("esp-sbm-clean", "no unknown files under EFI/sbm");
    } else {
        g.block(
            "esp-unknown-file",
            format!(
                "unknown file(s) under EFI/sbm not in receipt or runtime dirs: {}; remove them manually or inspect before uninstalling",
                unknown.join(", ")
            ),
        );
    }

    // 3. Remove the install receipt itself.
    if let Some(actual) = esp.file(RECEIPT_PATH) {
        removed_lower.insert(actual.path.to_ascii_lowercase());
        ops.push(UninstallEspOp::RemoveFile {
            path: actual.path.clone(),
            expected_sha256: Some(actual.sha256.clone()),
            reason: "install-receipt".into(),
        });
    }

    // 4. Remove empty directories created by SBM (deepest first), plus any
    //    subdirectories under the runtime dirs.
    let mut dirs_to_remove: BTreeSet<String> = BTreeSet::new();
    for d in &receipt.dirs {
        if esp.has_dir(d) {
            dirs_to_remove.insert(d.clone());
        }
    }
    for d in &esp.dirs {
        if is_runtime_path(d) {
            dirs_to_remove.insert(d.clone());
        }
    }
    let mut ordered_dirs: Vec<String> = dirs_to_remove.into_iter().collect();
    ordered_dirs.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| b.cmp(a))
    });
    for d in ordered_dirs {
        ops.push(UninstallEspOp::RmdirIfEmpty { path: d });
    }

    (ops, removed_lower)
}

/// Plan an uninstallation from a disk image. Never fails: every problem is
/// captured as a gate so the dry run explains itself.
pub fn plan_uninstall(disk: &DiscoveredDisk, opts: &UninstallOptions) -> UninstallPlan {
    let mut g = Gates::default();
    let chosen = choose_esp(disk, opts.esp.as_deref(), &mut g);
    let esp = chosen.and_then(|p| p.esp.as_ref());
    if let Some(p) = chosen
        && p.esp.is_none()
    {
        g.block(
            "esp-readable",
            format!(
                "ESP #{} is not a readable FAT volume: {}",
                p.number,
                p.esp_error.as_deref().unwrap_or("unknown")
            ),
        );
    }

    if disk.table.problems.is_empty() {
        g.pass(
            "gpt-clean",
            "protective MBR, both GPT headers and entry arrays agree",
        );
    } else {
        g.block(
            "gpt-clean",
            format!(
                "partition table needs repair first: {}",
                disk.table.problems.join("; ")
            ),
        );
    }
    if disk.gpt.mbr != MbrKind::Protective {
        g.block("mbr", "hybrid or missing protective MBR");
    }
    if disk.gpt.entry_count != gpt::ENTRY_COUNT {
        g.block(
            "gpt-entries",
            format!(
                "{} GPT entries; only the standard 128 are supported",
                disk.gpt.entry_count
            ),
        );
    }
    if disk.identity.read_only {
        g.block("target-writable", "the image file is read-only");
    }
    let apple: Vec<String> = disk
        .partitions
        .iter()
        .filter(|p| p.protection == PartitionProtectionClass::ProtectedAppleSystem)
        .map(|p| format!("#{} {}", p.number, p.type_name))
        .collect();
    if apple.is_empty() {
        g.pass("apple", "no Apple-protected partitions");
    } else {
        g.block(
            "apple",
            format!(
                "Apple-protected layout ({}); delegated to sbm-as",
                apple.join(", ")
            ),
        );
    }

    let receipt = match esp.map(|e| &e.sbm) {
        Some(SbmPresence::Installed { receipt }) => {
            g.pass(
                "sbm-installed",
                format!(
                    "SBM {} install receipt found (plan {})",
                    receipt.release_version, receipt.plan_id
                ),
            );
            Some(receipt.as_ref())
        }
        Some(SbmPresence::Absent) => {
            g.block("sbm-installed", "SBM is not installed on this ESP");
            None
        }
        Some(SbmPresence::Medium { .. }) => {
            g.block(
                "sbm-installed",
                "this disk is an SBM boot medium; nothing to uninstall",
            );
            None
        }
        Some(SbmPresence::Foreign { reason, .. }) => {
            g.block(
                "sbm-installed",
                format!("EFI/sbm exists without a valid install receipt ({reason}); refusing to guess what to remove"),
            );
            None
        }
        None => None,
    };

    let (esp_ops, removed_files_lower) = match (esp, receipt) {
        (Some(e), Some(r)) => plan_esp_removals(e, r, &mut g),
        _ => (Vec::new(), BTreeSet::new()),
    };

    let mut operations = Vec::new();
    let mut removed_partitions = Vec::new();
    let mut removed_partuuids = BTreeSet::new();
    if let Some(r) = receipt {
        for rp in &r.partitions {
            match disk.partition(&rp.partuuid) {
                Some(actual) => {
                    if actual.first_lba != rp.first_lba
                        || actual.last_lba != rp.last_lba
                        || !actual.type_guid.eq_ignore_ascii_case(&rp.type_guid)
                    {
                        g.block(
                            "partition-mismatch",
                            format!(
                                "partition {} changed since install (expected LBA {}-{} type {}, found LBA {}-{} type {})",
                                rp.partuuid,
                                rp.first_lba,
                                rp.last_lba,
                                rp.type_guid,
                                actual.first_lba,
                                actual.last_lba,
                                actual.type_guid
                            ),
                        );
                    } else if actual.protection != PartitionProtectionClass::Normal {
                        g.block(
                            "partition-protected",
                            format!(
                                "partition {} is classified as {:?}; refusing to delete",
                                rp.partuuid, actual.protection
                            ),
                        );
                    } else {
                        operations.push(StorageOp::DeletePartition {
                            partition_guid: actual.partuuid.clone(),
                        });
                        removed_partuuids.insert(actual.partuuid.to_ascii_lowercase());
                        removed_partitions.push(RemovedPartition {
                            role: rp.role.clone(),
                            number: actual.number,
                            partuuid: actual.partuuid.clone(),
                            type_guid: actual.type_guid.clone(),
                            first_lba: actual.first_lba,
                            last_lba: actual.last_lba,
                            sha256: rp.sha256.clone(),
                        });
                    }
                }
                None => {
                    g.warn(
                        "partition-missing",
                        format!(
                            "{} partition {} from receipt is already absent",
                            rp.role, rp.partuuid
                        ),
                    );
                }
            }
        }
    }

    if !removed_partitions.is_empty() {
        g.warn_ack(
            "delete-partitions",
            format!(
                "deletes {} SBM GPT partition entry/entries ({}); irreversible without the backup directory",
                removed_partitions.len(),
                removed_partitions
                    .iter()
                    .map(|p| format!("#{} {} ({})", p.number, p.role, p.partuuid))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            acks::DELETE_PARTITIONS,
        );
    }

    g.warn(
        "boot-entry",
        "no firmware boot entry or BootOrder is modified in this milestone",
    );

    let esp_fp = esp.map(|e| e.fingerprint.clone()).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(UNINSTALL_PLAN_SCHEMA.as_bytes());
    h.update(disk.table.table_sha256.as_bytes());
    h.update(esp_fp.as_bytes());
    if let Some(r) = receipt {
        h.update(r.plan_id.as_bytes());
    }
    let plan_id = uuid_v7(opts.now_unix_ms, &h.finalize());

    let touched: Vec<PartitionProtectionClass> = chosen
        .map(|p| p.protection)
        .filter(|c| *c != PartitionProtectionClass::Normal)
        .into_iter()
        .collect();
    let backup = backup_plan(disk, chosen);
    let destructive = !removed_partitions.is_empty();
    let mut storage = StorageOperationPlan {
        schema_version: sbm_types::SCHEMA_VERSION_V1.into(),
        plan_id: plan_id.clone(),
        target_disk: disk.identity.clone(),
        expected_partition_table_sha256: disk.table.table_sha256.clone(),
        operations,
        destructive,
        reversible: !destructive,
        touched_protected_classes: touched,
        dry_run_summary: Vec::new(),
    };
    if storage.blocks_by_default_safety() {
        g.block(
            "protected-classes",
            "the plan would touch a protected partition class",
        );
    } else {
        g.pass(
            "protected-classes",
            "no Apple, encrypted or active-recovery partition is touched",
        );
    }

    let preserved_files: Vec<FileRecord> = esp
        .map(|e| {
            e.files
                .iter()
                .filter(|f| !removed_files_lower.contains(&f.path.to_ascii_lowercase()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let preserved_partitions: Vec<PreservedPartition> = disk
        .gpt
        .partitions
        .iter()
        .zip(&disk.partitions)
        .filter(|(_, d)| !removed_partuuids.contains(&d.partuuid.to_ascii_lowercase()))
        .map(|(p, d)| PreservedPartition {
            number: p.number,
            partuuid: p.unique_guid.to_string(),
            type_guid: p.type_guid.to_string(),
            first_lba: p.first_lba,
            last_lba: p.last_lba,
            attributes: p.attributes,
            protection: d.protection,
        })
        .collect();

    let blocked = g.blocked();
    let mut plan = UninstallPlan {
        schema: UNINSTALL_PLAN_SCHEMA.into(),
        plan_id,
        created_unix_ms: opts.now_unix_ms,
        tool: tool_version(),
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
        installed_plan_id: receipt.map(|r| r.plan_id.clone()),
        release_version: receipt.map(|r| r.release_version.clone()),
        storage: storage.clone(),
        removed_partitions,
        esp_ops,
        preserved_files,
        preserved_partitions,
        backup,
        required_acks: g.required_acks(),
        blocked,
        gates: g.0.clone(),
    };
    storage.dry_run_summary = summarize(&plan, &g);
    plan.storage = storage;
    plan
}

fn summarize(plan: &UninstallPlan, g: &Gates) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "target {} ({}), partition table {}",
        plan.target.identity.stable_id,
        mib(plan.target.identity.size_bytes),
        &plan.target.table_sha256[..16]
    ));
    if let Some(esp) = &plan.target.esp {
        for op in &plan.esp_ops {
            match op {
                UninstallEspOp::RemoveFile { path, reason, .. } => {
                    out.push(format!("ESP #{}: remove {path} ({reason})", esp.number));
                }
                UninstallEspOp::RmdirIfEmpty { path } => {
                    out.push(format!("ESP #{}: rmdir-if-empty {path}", esp.number));
                }
            }
        }
    }
    for p in &plan.removed_partitions {
        out.push(format!(
            "delete partition #{} ({}) at LBA {}-{}, PARTUUID {}",
            p.number, p.role, p.first_lba, p.last_lba, p.partuuid
        ));
    }
    out.push(format!(
        "preserve {} non-SBM ESP files and {} non-SBM partitions unchanged",
        plan.preserved_files.len(),
        plan.preserved_partitions.len()
    ));
    out.push(format!(
        "back up {} (MBR + both GPTs + ESP) before the first write",
        mib(plan.backup.total_bytes)
    ));
    out.push("firmware variables and BootOrder: not touched".into());
    out.extend(g.summary());
    out.push(if plan.blocked {
        "RESULT: blocked; nothing can be executed from this plan".into()
    } else if plan.required_acks.is_empty() {
        format!("RESULT: executable with --confirm {}", plan.plan_id)
    } else {
        format!(
            "RESULT: executable with --confirm {} {}",
            plan.plan_id,
            plan.required_acks
                .iter()
                .map(|a| format!("--ack {a}"))
                .collect::<Vec<_>>()
                .join(" ")
        )
    });
    out
}
