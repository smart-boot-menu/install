//! Execute a verified [`InstallPlan`] against an existing disk image file.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use fatfs::{FileSystem, FsOptions};
use serde::{Deserialize, Serialize};

use sbm_media::core_input::{UKI_LIMIT, slot_uki_path};
use sbm_media::esp::{self, fat_err};
use sbm_media::gpt::{self, GptPartition, Guid};
use sbm_media::io::{Slice, sha256_file, sha256_hex, sha256_range};
use sbm_media::pe;
use sbm_media::safety::open_regular_input;
use sbm_media::verity;
use sbm_plan::esp_scan::SbmPresence;
use sbm_plan::install::{EspOp, FileSource, INSTALL_PLAN_SCHEMA, InstallPlan};

use crate::backup::{restore, take_backup};
use crate::error::{ExecError, Result};
use crate::fault::{FaultInjection, FaultPoint};
use crate::oplog::OpLog;
use crate::target::{TargetImage, copy_range_verbatim};

#[derive(Debug, Clone)]
pub struct InstallExecOptions<'a> {
    pub confirm: &'a str,
    pub acks: &'a [String],
    pub backup_dir: &'a Path,
    pub log_path: &'a Path,
    pub fault: FaultInjection,
    /// Deterministic FAT timestamp (Unix seconds). If `None`, uses
    /// `plan.created_unix_ms / 1000` (falling back to 1980-01-01 if 0).
    pub unix_time: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReport {
    pub plan_id: String,
    pub target_stable_id: String,
    pub table_sha256_before: String,
    pub table_sha256_after: String,
    pub esp_fingerprint_after: String,
    pub partitions_added: usize,
    pub files_added: usize,
    pub roothash_verified: String,
}

fn check_preflight(plan: &InstallPlan, opts: &InstallExecOptions<'_>) -> Result<()> {
    if plan.schema != INSTALL_PLAN_SCHEMA {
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
    if plan.target.esp.is_none() || plan.arch.is_none() {
        return Err(ExecError::Preflight(
            "plan has no selected ESP or architecture".into(),
        ));
    }
    Ok(())
}

fn parse_guid(text: &str, what: &str) -> Result<Guid> {
    text.parse::<Guid>()
        .map_err(|e| ExecError::Preflight(format!("invalid {what} GUID {text}: {e}")))
}

/// Execute `plan` against `target_path` using artifacts from `media_path`.
///
/// Any failure after the backup step triggers an automatic byte-for-byte
/// rollback of the MBR, both GPTs and the ESP (except when a `CrashAfter`
/// fault is injected to simulate abrupt power loss).
pub fn execute_install(
    plan: &InstallPlan,
    media_path: &Path,
    target_path: &Path,
    opts: &InstallExecOptions<'_>,
) -> Result<InstallReport> {
    check_preflight(plan, opts)?;

    // Step 1: verify media & open target safely (before creating op log / backup).
    let media = open_regular_input(media_path)?;
    if media.size != plan.media.size_bytes {
        return Err(ExecError::Preflight(format!(
            "media size {} does not match plan ({})",
            media.size, plan.media.size_bytes
        )));
    }
    let media_sha = sha256_file(&media.file).map_err(|e| ExecError::io(media_path, e))?;
    if media_sha != plan.media.sha256 {
        return Err(ExecError::Preflight(format!(
            "media sha256 {media_sha} does not match plan ({})",
            plan.media.sha256
        )));
    }
    let media_gpt = gpt::read_gpt_strict(&media.file, media.size, "media")?;
    let media_esp = media_gpt
        .partitions
        .first()
        .ok_or_else(|| ExecError::Preflight("media has no ESP partition".into()))?;

    let target = TargetImage::open(target_path)?;
    if target.same_file_as(&media.file, media_path)? {
        return Err(ExecError::Preflight(
            "target and media refer to the same file".into(),
        ));
    }

    // Step 2: re-discover target and verify zero drift from plan.
    let disk = sbm_plan::discover(target_path)?;
    if disk.identity.stable_id != plan.target.identity.stable_id
        || disk.identity.size_bytes != plan.target.identity.size_bytes
    {
        return Err(ExecError::Preflight(format!(
            "target identity changed: expected {} ({} bytes), found {} ({} bytes)",
            plan.target.identity.stable_id,
            plan.target.identity.size_bytes,
            disk.identity.stable_id,
            disk.identity.size_bytes
        )));
    }
    if disk.table.table_sha256 != plan.target.table_sha256 {
        return Err(ExecError::Preflight(format!(
            "target partition table changed since planning (expected {}, found {})",
            plan.target.table_sha256, disk.table.table_sha256
        )));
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

    // Step 3 + 4: open operation log and take full backup before any write.
    let mut log = OpLog::open(opts.log_path, &plan.plan_id, "install")?;
    log.record(
        "preflight",
        "ok",
        format!(
            "confirmed {}, media {}, target {} verified unchanged",
            plan.plan_id,
            &media_sha[..16],
            disk.identity.stable_id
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

    let run_result = apply_and_verify(
        plan,
        &media.file,
        media_esp,
        &target,
        target_path,
        &disk,
        opts,
        &mut log,
    );

    match run_result {
        Ok(report) => {
            log.record("install", "ok", "installation completed and verified")?;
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
            // Drop open writable handle before restore opens its own handle cleanly.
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

#[allow(clippy::too_many_arguments)]
fn apply_and_verify(
    plan: &InstallPlan,
    media_file: &std::fs::File,
    media_esp: &GptPartition,
    target: &TargetImage,
    target_path: &Path,
    disk: &sbm_plan::DiscoveredDisk,
    opts: &InstallExecOptions<'_>,
    log: &mut OpLog,
) -> Result<InstallReport> {
    opts.fault.check(FaultPoint::AfterBackup)?;

    // Step 5: copy new partition images into unallocated space and verify SHA-256.
    for np in &plan.new_partitions {
        // Double-check the destination extent does not overlap any existing partition.
        for existing in &disk.gpt.partitions {
            if np.first_lba <= existing.last_lba && existing.first_lba <= np.last_lba {
                return Err(ExecError::Preflight(format!(
                    "planned partition #{} overlaps existing partition #{}",
                    np.number, existing.number
                )));
            }
        }
        let len = np.sectors * gpt::SECTOR;
        let src_off = np.source_first_lba * gpt::SECTOR;
        let dst_off = np.first_lba * gpt::SECTOR;
        log.record(
            "copy-partition",
            "start",
            format!(
                "{} #{} -> LBA {}-{} ({len} bytes)",
                np.role, np.number, np.first_lba, np.last_lba
            ),
        )?;
        copy_range_verbatim(media_file, src_off, &target.file, dst_off, len)
            .map_err(|e| ExecError::io(&target.path, e))?;
        target
            .file
            .sync_data()
            .map_err(|e| ExecError::io(&target.path, e))?;
        let written_sha =
            sha256_range(&target.file, dst_off, len).map_err(|e| ExecError::io(&target.path, e))?;
        if written_sha != np.sha256 {
            return Err(ExecError::Verify(format!(
                "copied {} partition digest mismatch: expected {}, found {}",
                np.role, np.sha256, written_sha
            )));
        }
        log.record(
            "copy-partition",
            "ok",
            format!(
                "{} #{} verified sha256 {}",
                np.role,
                np.number,
                &written_sha[..16]
            ),
        )?;
    }
    opts.fault.check(FaultPoint::AfterPartitionCopy)?;

    // Step 6: rewrite GPT entries in place (backup GPT first, then primary GPT).
    let mut updated_parts = disk.gpt.partitions.clone();
    for np in &plan.new_partitions {
        updated_parts.push(GptPartition {
            number: np.number,
            type_guid: parse_guid(&np.type_guid, "type")?,
            unique_guid: parse_guid(&np.partuuid, "partuuid")?,
            first_lba: np.first_lba,
            last_lba: np.last_lba,
            attributes: np.attributes,
            name: np.name.clone(),
        });
    }
    log.record(
        "gpt-rewrite",
        "start",
        format!("adding {} GPT entry/entries", plan.new_partitions.len()),
    )?;
    gpt::rewrite_entries(&target.file, target.size, &updated_parts, "target")?;
    log.record("gpt-rewrite", "ok", "backup and primary GPT updated")?;
    opts.fault.check(FaultPoint::AfterGptWrite)?;

    // Step 7: apply ESP directory and file operations (never overwrite; receipt last).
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

    // Pre-load all bytes from media/inline and verify digests before mounting target ESP.
    let mut payloads: Vec<(usize, Vec<u8>)> = Vec::new();
    for (idx, op) in plan.esp_ops.iter().enumerate() {
        if let EspOp::WriteFile {
            path,
            size,
            sha256,
            source,
        } = op
        {
            let bytes = match source {
                FileSource::Media { path: mpath } => esp::read_file(
                    media_file,
                    media_esp.offset(),
                    media_esp.size(),
                    mpath,
                    UKI_LIMIT,
                    "media ESP",
                )?
                .ok_or_else(|| ExecError::Preflight(format!("media ESP lacks {mpath}")))?,
                FileSource::Inline { text } => text.as_bytes().to_vec(),
            };
            if bytes.len() as u64 != *size || sha256_hex(&bytes) != *sha256 {
                return Err(ExecError::Verify(format!(
                    "source bytes for {path} do not match plan size/digest"
                )));
            }
            payloads.push((idx, bytes));
        }
    }

    let mut files_written = 0usize;
    {
        let fs_opts = FsOptions::new()
            .update_accessed_date(false)
            .time_provider(esp::time_provider(unix_time));
        let fs = FileSystem::new(Slice::writable(&target.file, esp_offset, esp_len), fs_opts)
            .map_err(|e| ExecError::Media(fat_err("target ESP", format!("mount: {e}"))))?;
        let result: Result<()> = (|| {
            let root = fs.root_dir();
            for (idx, op) in plan.esp_ops.iter().enumerate() {
                match op {
                    EspOp::Mkdir { path } => {
                        if root.open_dir(path).is_err() {
                            root.create_dir(path)
                                .map_err(|e| ExecError::Fat(format!("mkdir {path}: {e}")))?;
                            log.record("esp-mkdir", "ok", path.clone())?;
                        }
                    }
                    EspOp::WriteFile { path, size, .. } => {
                        let is_receipt = path.eq_ignore_ascii_case(&plan.receipt_path);
                        if is_receipt {
                            opts.fault.check(FaultPoint::BeforeReceipt)?;
                        }
                        if root.open_file(path).is_ok() {
                            return Err(ExecError::Fat(format!(
                                "{path} already exists on target ESP; refusing to overwrite"
                            )));
                        }
                        let (_, bytes) = payloads
                            .iter()
                            .find(|(i, _)| *i == idx)
                            .ok_or_else(|| ExecError::Fat(format!("missing payload for {path}")))?;
                        let mut f = root
                            .create_file(path)
                            .map_err(|e| ExecError::Fat(format!("create {path}: {e}")))?;
                        f.truncate()
                            .map_err(|e| ExecError::Fat(format!("truncate {path}: {e}")))?;
                        f.write_all(bytes)
                            .map_err(|e| ExecError::Fat(format!("write {path}: {e}")))?;
                        f.flush()
                            .map_err(|e| ExecError::Fat(format!("flush {path}: {e}")))?;
                        drop(f);
                        log.record("esp-write", "ok", format!("{path} ({size} bytes)"))?;
                        let file_idx = files_written;
                        files_written += 1;
                        opts.fault.check(FaultPoint::AfterEspWriteFile(file_idx))?;
                    }
                }
            }
            Ok(())
        })();
        // Always flush/unmount before propagating any fault so crash tests see a valid FAT state.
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
    opts.fault.check(FaultPoint::AfterReceipt)?;

    // Step 8: full post-verification.
    let after = sbm_plan::discover(target_path)?;
    if !after.table.problems.is_empty() {
        return Err(ExecError::Verify(format!(
            "post-install GPT has problems: {}",
            after.table.problems.join("; ")
        )));
    }

    // 8a. All preserved partitions remain identical.
    for pp in &plan.preserved_partitions {
        let cur = after
            .gpt
            .partitions
            .iter()
            .find(|p| p.unique_guid.to_string().eq_ignore_ascii_case(&pp.partuuid))
            .ok_or_else(|| {
                ExecError::Verify(format!(
                    "preserved partition {} missing after install",
                    pp.partuuid
                ))
            })?;
        if cur.number != pp.number
            || cur.first_lba != pp.first_lba
            || cur.last_lba != pp.last_lba
            || cur.attributes != pp.attributes
            || !cur
                .type_guid
                .to_string()
                .eq_ignore_ascii_case(&pp.type_guid)
        {
            return Err(ExecError::Verify(format!(
                "preserved partition {} metadata changed",
                pp.partuuid
            )));
        }
    }

    // 8b. All new partitions present with exact metadata and content digests.
    let mut root_part = None;
    let mut verity_part = None;
    for np in &plan.new_partitions {
        let cur = after
            .gpt
            .partitions
            .iter()
            .find(|p| p.unique_guid.to_string().eq_ignore_ascii_case(&np.partuuid))
            .ok_or_else(|| {
                ExecError::Verify(format!("new partition {} missing from GPT", np.partuuid))
            })?;
        if cur.number != np.number
            || cur.first_lba != np.first_lba
            || cur.last_lba != np.last_lba
            || cur.attributes != np.attributes
        {
            return Err(ExecError::Verify(format!(
                "new partition {} metadata mismatch",
                np.partuuid
            )));
        }
        let actual_sha = sha256_range(&target.file, cur.offset(), cur.size())
            .map_err(|e| ExecError::io(&target.path, e))?;
        if actual_sha != np.sha256 {
            return Err(ExecError::Verify(format!(
                "new partition {} sha256 mismatch after install",
                np.partuuid
            )));
        }
        if np.role == "root" {
            root_part = Some(cur);
        } else if np.role == "verity" {
            verity_part = Some(cur);
        }
    }

    // 8c. Recompute dm-verity over installed root+verity and cross-check UKI roothash & PARTUUIDs.
    let arch = plan
        .arch
        .ok_or_else(|| ExecError::Verify("plan missing arch".into()))?;
    let (rp, vp) = match (root_part, verity_part) {
        (Some(r), Some(v)) => (r, v),
        _ => {
            return Err(ExecError::Verify(
                "missing installed root or verity partition".into(),
            ));
        }
    };
    let verity_report = verity::verify(
        &target.file,
        rp.offset(),
        rp.size(),
        &target.file,
        vp.offset(),
        vp.size(),
        "installed root/verity",
    )?;
    let (expected_root_guid, expected_verity_guid) =
        verity::partuuids_from_roothash(&verity_report.root_hash)
            .ok_or_else(|| ExecError::Verify("could not derive PARTUUIDs from roothash".into()))?;
    if rp.unique_guid != expected_root_guid || vp.unique_guid != expected_verity_guid {
        return Err(ExecError::Verify(
            "installed root/verity PARTUUIDs do not match recomputed roothash".into(),
        ));
    }

    let uki_path = slot_uki_path("slot-a", arch);
    let uki_bytes = esp::read_file(
        &target.file,
        esp_offset,
        esp_len,
        &uki_path,
        UKI_LIMIT,
        "target ESP",
    )?
    .ok_or_else(|| ExecError::Verify(format!("installed UKI {uki_path} missing")))?;
    let uki_info = pe::inspect_uki(&uki_bytes, arch, &uki_path)?;
    if uki_info.roothash != verity_report.root_hash {
        return Err(ExecError::Verify(format!(
            "installed UKI roothash {} does not match verity tree {}",
            uki_info.roothash, verity_report.root_hash
        )));
    }

    // 8d. Check ESP preserved files, newly written files, and install receipt.
    let esp_after = after
        .partition(&plan_esp.partuuid)
        .and_then(|p| p.esp.as_ref())
        .ok_or_else(|| ExecError::Verify("ESP unreadable after install".into()))?;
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
    for op in &plan.esp_ops {
        if let EspOp::WriteFile {
            path, size, sha256, ..
        } = op
        {
            let cur = esp_after
                .file(path)
                .ok_or_else(|| ExecError::Verify(format!("planned ESP file {path} missing")))?;
            if cur.size != *size || cur.sha256 != *sha256 {
                return Err(ExecError::Verify(format!(
                    "planned ESP file {path} digest/size mismatch"
                )));
            }
        }
    }
    match &esp_after.sbm {
        SbmPresence::Installed { receipt } if receipt.plan_id == plan.plan_id => {}
        other => {
            return Err(ExecError::Verify(format!(
                "expected installed SBM receipt for {}, found {other:?}",
                plan.plan_id
            )));
        }
    }

    log.record(
        "post-verify",
        "ok",
        format!(
            "verified {} preserved files, {} new files, verity roothash {}",
            plan.preserved_files.len(),
            files_written,
            &verity_report.root_hash[..16]
        ),
    )?;

    let esp_fingerprint_after = esp_after.fingerprint.clone();
    Ok(InstallReport {
        plan_id: plan.plan_id.clone(),
        target_stable_id: after.identity.stable_id,
        table_sha256_before: plan.target.table_sha256.clone(),
        table_sha256_after: after.table.table_sha256,
        esp_fingerprint_after,
        partitions_added: plan.new_partitions.len(),
        files_added: files_written,
        roothash_verified: verity_report.root_hash,
    })
}
