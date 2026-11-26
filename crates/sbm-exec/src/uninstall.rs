//! Execute a verified [`UninstallPlan`] against an existing disk image file.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use fatfs::{FileSystem, FsOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sbm_media::esp::{self, fat_err};
use sbm_media::gpt;
use sbm_media::io::Slice;
use sbm_plan::esp_scan::SbmPresence;
use sbm_plan::uninstall::{UNINSTALL_PLAN_SCHEMA, UninstallEspOp, UninstallPlan};

use crate::backup::{restore, take_backup};
use crate::error::{ExecError, Result};
use crate::fault::{FaultInjection, FaultPoint};
use crate::oplog::OpLog;
use crate::target::TargetImage;

#[derive(Debug, Clone)]
pub struct UninstallExecOptions<'a> {
    pub confirm: &'a str,
    pub acks: &'a [String],
    pub backup_dir: &'a Path,
    pub log_path: &'a Path,
    pub fault: FaultInjection,
    pub unix_time: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub plan_id: String,
    pub target_stable_id: String,
    pub table_sha256_before: String,
    pub table_sha256_after: String,
    pub esp_fingerprint_after: String,
    pub partitions_removed: usize,
    pub files_removed: usize,
}

fn check_preflight(plan: &UninstallPlan, opts: &UninstallExecOptions<'_>) -> Result<()> {
    if plan.schema != UNINSTALL_PLAN_SCHEMA {
        return Err(ExecError::Preflight(format!(
            "unexpected plan schema {}",
            plan.schema
        )));
    }
    if plan.blocked {
        let reasons: Vec<&str> = plan
            .gates
            .iter()
            .filter(|g| g.status == sbm_plan::GateStatus::Block)
            .map(|g| g.message.as_str())
            .collect();
        return Err(ExecError::Preflight(format!(
            "plan {} is blocked: {}",
            plan.plan_id,
            reasons.join("; ")
        )));
    }
    if opts.confirm != plan.plan_id {
        return Err(ExecError::Preflight(format!(
            "--confirm {} does not match plan_id {}",
            opts.confirm, plan.plan_id
        )));
    }
    let given: BTreeSet<&str> = opts.acks.iter().map(String::as_str).collect();
    let missing: Vec<&str> = plan
        .required_acks
        .iter()
        .map(String::as_str)
        .filter(|a| !given.contains(*a))
        .collect();
    if !missing.is_empty() {
        return Err(ExecError::Preflight(format!(
            "missing required acknowledgement(s): {}",
            missing
                .iter()
                .map(|a| format!("--ack {a}"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if plan.target.esp.is_none() {
        return Err(ExecError::Preflight("plan has no selected ESP".into()));
    }
    Ok(())
}

/// Execute `plan` against `target_path`.
pub fn execute_uninstall(
    plan: &UninstallPlan,
    target_path: &Path,
    opts: &UninstallExecOptions<'_>,
) -> Result<UninstallReport> {
    check_preflight(plan, opts)?;

    let target = TargetImage::open(target_path)?;
    let disk = sbm_plan::discover(target_path)?;
    if disk.identity.stable_id != plan.target.identity.stable_id
        || disk.identity.size_bytes != plan.target.identity.size_bytes
    {
        return Err(ExecError::Preflight(
            "target identity changed since planning".into(),
        ));
    }
    if disk.table.table_sha256 != plan.target.table_sha256 {
        return Err(ExecError::Preflight(
            "target partition table changed since planning".into(),
        ));
    }
    let plan_esp = plan
        .target
        .esp
        .as_ref()
        .ok_or_else(|| ExecError::Preflight("plan has no ESP".into()))?;
    let cur_esp = disk
        .partition(&plan_esp.partuuid)
        .ok_or_else(|| ExecError::Preflight(format!("ESP {} vanished", plan_esp.partuuid)))?;
    let cur_esp_info = cur_esp
        .esp
        .as_ref()
        .ok_or_else(|| ExecError::Preflight("ESP is no longer readable".into()))?;
    if cur_esp.first_lba != plan_esp.first_lba
        || cur_esp.last_lba != plan_esp.last_lba
        || cur_esp_info.fingerprint != plan_esp.fingerprint
    {
        return Err(ExecError::Preflight(
            "target ESP contents changed since planning".into(),
        ));
    }

    let mut log = OpLog::open(opts.log_path, &plan.plan_id, "uninstall")?;
    log.record(
        "preflight",
        "ok",
        format!(
            "confirmed {}, target {} verified unchanged",
            plan.plan_id, disk.identity.stable_id
        ),
    )?;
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

    let run_result = apply_and_verify(plan, &target, target_path, &disk, opts, &mut log);
    match run_result {
        Ok(report) => {
            log.record("uninstall", "ok", "uninstallation completed and verified")?;
            Ok(report)
        }
        Err(err) => {
            if opts.fault.is_crash(&err) {
                let _ = log.record("crash", "simulated", err.to_string());
                return Err(err);
            }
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
                Err(rb_err) => {
                    let _ = log.record("rollback", "error", rb_err.to_string());
                    Err(ExecError::RollbackFailed {
                        cause: err.to_string(),
                        rollback: rb_err.to_string(),
                    })
                }
            }
        }
    }
}

fn sha256_fat_file<T: fatfs::ReadWriteSeek>(
    mut file: fatfs::File<'_, T>,
    path: &str,
) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ExecError::Fat(format!("read {path}: {e}")))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn dir_is_empty<T: fatfs::ReadWriteSeek>(dir: &fatfs::Dir<'_, T>, path: &str) -> Result<bool> {
    for entry in dir.iter() {
        let entry = entry.map_err(|e| ExecError::Fat(format!("readdir {path}: {e}")))?;
        let name = entry.file_name();
        if name != "." && name != ".." {
            return Ok(false);
        }
    }
    Ok(true)
}

fn apply_and_verify(
    plan: &UninstallPlan,
    target: &TargetImage,
    target_path: &Path,
    disk: &sbm_plan::DiscoveredDisk,
    opts: &UninstallExecOptions<'_>,
    log: &mut OpLog,
) -> Result<UninstallReport> {
    opts.fault.check(FaultPoint::AfterBackup)?;

    let plan_esp = plan
        .target
        .esp
        .as_ref()
        .ok_or_else(|| ExecError::Preflight("plan has no ESP".into()))?;
    let esp_offset = plan_esp.first_lba * gpt::SECTOR;
    let esp_len = (plan_esp.last_lba - plan_esp.first_lba + 1) * gpt::SECTOR;
    let unix_time = opts
        .unix_time
        .unwrap_or((plan.created_unix_ms / 1000) as i64);

    let mut files_removed = 0usize;
    {
        let fs_opts = FsOptions::new()
            .update_accessed_date(false)
            .time_provider(esp::time_provider(unix_time));
        let fs = FileSystem::new(Slice::writable(&target.file, esp_offset, esp_len), fs_opts)
            .map_err(|e| ExecError::Media(fat_err("target ESP", format!("mount: {e}"))))?;
        let result: Result<()> = (|| {
            let root = fs.root_dir();
            for op in &plan.esp_ops {
                match op {
                    UninstallEspOp::RemoveFile {
                        path,
                        expected_sha256,
                        ..
                    } => {
                        if let Some(expected) = expected_sha256 {
                            let f = root
                                .open_file(path)
                                .map_err(|e| ExecError::Fat(format!("open {path}: {e}")))?;
                            let actual = sha256_fat_file(f, path)?;
                            if !actual.eq_ignore_ascii_case(expected) {
                                return Err(ExecError::Verify(format!(
                                    "{path} sha256 changed before removal: expected {expected}, found {actual}"
                                )));
                            }
                        }
                        root.remove(path)
                            .map_err(|e| ExecError::Fat(format!("remove {path}: {e}")))?;
                        log.record("esp-remove", "ok", path.clone())?;
                        let idx = files_removed;
                        files_removed += 1;
                        opts.fault.check(FaultPoint::AfterEspWriteFile(idx))?;
                    }
                    UninstallEspOp::RmdirIfEmpty { path } => match root.open_dir(path) {
                        Ok(dir) => {
                            let empty = dir_is_empty(&dir, path)?;
                            drop(dir);
                            if empty {
                                root.remove(path)
                                    .map_err(|e| ExecError::Fat(format!("rmdir {path}: {e}")))?;
                                log.record("esp-rmdir", "ok", path.clone())?;
                            } else {
                                log.record("esp-rmdir", "skipped-non-empty", path.clone())?;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(ExecError::Fat(format!("opendir {path}: {e}"))),
                    },
                }
            }
            Ok(())
        })();
        let unmount = fs
            .unmount()
            .map_err(|e| ExecError::Media(fat_err("target ESP", format!("unmount: {e}"))));
        target
            .file
            .sync_all()
            .map_err(|e| ExecError::io(&target.path, e))?;
        result?;
        unmount?;
    }

    // Remove the receipt-owned GPT entries.
    if !plan.removed_partitions.is_empty() {
        let drop_set: BTreeSet<String> = plan
            .removed_partitions
            .iter()
            .map(|p| p.partuuid.to_ascii_lowercase())
            .collect();
        let remaining: Vec<_> = disk
            .gpt
            .partitions
            .iter()
            .filter(|p| !drop_set.contains(&p.unique_guid.to_string().to_ascii_lowercase()))
            .cloned()
            .collect();
        log.record(
            "gpt-rewrite",
            "start",
            format!(
                "removing {} SBM GPT entry/entries",
                plan.removed_partitions.len()
            ),
        )?;
        gpt::rewrite_entries(&target.file, target.size, &remaining, "target")?;
        log.record("gpt-rewrite", "ok", "backup and primary GPT updated")?;
    }
    opts.fault.check(FaultPoint::AfterGptWrite)?;

    // Post-verify.
    let after = sbm_plan::discover(target_path)?;
    if !after.table.problems.is_empty() {
        return Err(ExecError::Verify(format!(
            "post-uninstall GPT has problems: {}",
            after.table.problems.join("; ")
        )));
    }
    for pp in &plan.preserved_partitions {
        let cur = after
            .gpt
            .partitions
            .iter()
            .find(|p| p.unique_guid.to_string().eq_ignore_ascii_case(&pp.partuuid))
            .ok_or_else(|| {
                ExecError::Verify(format!("preserved partition {} missing", pp.partuuid))
            })?;
        if cur.number != pp.number
            || cur.first_lba != pp.first_lba
            || cur.last_lba != pp.last_lba
            || cur.attributes != pp.attributes
        {
            return Err(ExecError::Verify(format!(
                "preserved partition {} changed",
                pp.partuuid
            )));
        }
    }
    for rp in &plan.removed_partitions {
        if after.partition(&rp.partuuid).is_some() {
            return Err(ExecError::Verify(format!(
                "removed partition {} still present",
                rp.partuuid
            )));
        }
    }
    let esp_after = after
        .partition(&plan_esp.partuuid)
        .and_then(|p| p.esp.as_ref())
        .ok_or_else(|| ExecError::Verify("ESP unreadable after uninstall".into()))?;
    for pf in &plan.preserved_files {
        let cur = esp_after
            .file(&pf.path)
            .ok_or_else(|| ExecError::Verify(format!("preserved ESP file {} missing", pf.path)))?;
        if cur.size != pf.size || cur.sha256 != pf.sha256 {
            return Err(ExecError::Verify(format!(
                "preserved ESP file {} changed",
                pf.path
            )));
        }
    }
    if esp_after.sbm != SbmPresence::Absent {
        return Err(ExecError::Verify(format!(
            "expected SBM absent after uninstall, found {:?}",
            esp_after.sbm
        )));
    }
    log.record(
        "post-verify",
        "ok",
        format!(
            "verified {} preserved files, {} removed files, {} removed partitions",
            plan.preserved_files.len(),
            files_removed,
            plan.removed_partitions.len()
        ),
    )?;

    let esp_fingerprint_after = esp_after.fingerprint.clone();
    Ok(UninstallReport {
        plan_id: plan.plan_id.clone(),
        target_stable_id: after.identity.stable_id,
        table_sha256_before: plan.target.table_sha256.clone(),
        table_sha256_after: after.table.table_sha256,
        esp_fingerprint_after,
        partitions_removed: plan.removed_partitions.len(),
        files_removed,
    })
}
