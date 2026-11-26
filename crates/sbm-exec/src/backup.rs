//! Backup and byte-for-byte restore of MBR, both GPTs and the target ESP.

use std::fs::OpenOptions;
use std::path::Path;

use serde::{Deserialize, Serialize};

use sbm_media::MediaError;
use sbm_media::io::{copy_range, sha256_range};
use sbm_media::metadata::to_json;
use sbm_media::safety::{open_regular_input, reject_device_path, write_small_output};
use sbm_plan::install::BackupPlan;

use crate::error::{ExecError, Result};
use crate::oplog::OpLog;
use crate::target::{TargetImage, copy_range_verbatim};

pub const BACKUP_SCHEMA: &str = "sbm-install.backup.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRegionRecord {
    pub name: String,
    pub file: String,
    pub offset: u64,
    pub len: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema: String,
    pub plan_id: String,
    pub target_stable_id: String,
    pub target_size_bytes: u64,
    pub table_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_partuuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_fingerprint: Option<String>,
    pub regions: Vec<BackupRegionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub plan_id: String,
    pub target_stable_id: String,
    pub table_sha256: String,
    pub regions_restored: usize,
}

fn region_filename(name: &str) -> String {
    if name == "esp" {
        "esp.img".into()
    } else {
        format!("{name}.bin")
    }
}

fn prepare_empty_backup_dir(backup_dir: &Path) -> Result<()> {
    reject_device_path(backup_dir)?;
    match std::fs::symlink_metadata(backup_dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(ExecError::Backup(format!(
                    "{} exists and is not a directory",
                    backup_dir.display()
                )));
            }
            let mut entries =
                std::fs::read_dir(backup_dir).map_err(|e| ExecError::io(backup_dir, e))?;
            if entries.next().is_some() {
                return Err(ExecError::Backup(format!(
                    "backup directory {} is not empty; refusing to overwrite an earlier backup",
                    backup_dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(backup_dir).map_err(|e| ExecError::io(backup_dir, e))?;
        }
        Err(e) => return Err(ExecError::io(backup_dir, e)),
    }
    Ok(())
}

/// Back up every region listed in `plan` into a fresh empty directory.
#[allow(clippy::too_many_arguments)]
pub fn take_backup(
    target: &TargetImage,
    plan_id: &str,
    target_stable_id: &str,
    table_sha256: &str,
    esp_partuuid: Option<&str>,
    esp_fingerprint: Option<&str>,
    plan: &BackupPlan,
    backup_dir: &Path,
    log: &mut OpLog,
) -> Result<BackupManifest> {
    prepare_empty_backup_dir(backup_dir)?;
    log.record(
        "backup",
        "start",
        format!(
            "backing up {} region(s) to {}",
            plan.regions.len(),
            backup_dir.display()
        ),
    )?;
    let mut records = Vec::new();
    for region in &plan.regions {
        let end = region
            .offset
            .checked_add(region.len)
            .ok_or_else(|| ExecError::Backup(format!("region {} overflows offset", region.name)))?;
        if end > target.size {
            return Err(ExecError::Backup(format!(
                "region {} ({}..{}) exceeds target size {}",
                region.name, region.offset, end, target.size
            )));
        }
        let fname = region_filename(&region.name);
        let out_path = backup_dir.join(&fname);
        let out = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|e| ExecError::io(&out_path, e))?;
        out.set_len(region.len)
            .map_err(|e| ExecError::io(&out_path, e))?;
        copy_range(&target.file, region.offset, &out, 0, region.len)
            .map_err(|e| ExecError::io(&out_path, e))?;
        out.sync_all().map_err(|e| ExecError::io(&out_path, e))?;
        let src_sha = sha256_range(&target.file, region.offset, region.len)
            .map_err(|e| ExecError::io(&target.path, e))?;
        let dst_sha = sha256_range(&out, 0, region.len).map_err(|e| ExecError::io(&out_path, e))?;
        if src_sha != dst_sha {
            return Err(ExecError::Backup(format!(
                "backup verification failed for {}: target {}, copy {}",
                region.name, src_sha, dst_sha
            )));
        }
        log.record(
            "backup-region",
            "ok",
            format!(
                "{} -> {} ({} bytes, sha256 {})",
                region.name,
                fname,
                region.len,
                &dst_sha[..16]
            ),
        )?;
        records.push(BackupRegionRecord {
            name: region.name.clone(),
            file: fname,
            offset: region.offset,
            len: region.len,
            sha256: dst_sha,
        });
    }
    let manifest = BackupManifest {
        schema: BACKUP_SCHEMA.into(),
        plan_id: plan_id.into(),
        target_stable_id: target_stable_id.into(),
        target_size_bytes: target.size,
        table_sha256: table_sha256.into(),
        esp_partuuid: esp_partuuid.map(str::to_string),
        esp_fingerprint: esp_fingerprint.map(str::to_string),
        regions: records,
    };
    let manifest_bytes = to_json(&manifest)?;
    write_small_output(&backup_dir.join("backup.json"), &manifest_bytes)?;
    log.record("backup", "ok", "backup.json written and verified")?;
    Ok(manifest)
}

pub fn load_backup_manifest(backup_dir: &Path) -> Result<BackupManifest> {
    reject_device_path(backup_dir)?;
    let path = backup_dir.join("backup.json");
    let input = open_regular_input(&path)?;
    let manifest: BackupManifest = serde_json::from_reader(&input.file)?;
    if manifest.schema != BACKUP_SCHEMA {
        return Err(ExecError::Backup(format!(
            "unexpected backup schema {}",
            manifest.schema
        )));
    }
    Ok(manifest)
}

/// Restore a target image from a verified backup directory.
pub fn restore(
    target_path: &Path,
    backup_dir: &Path,
    log: Option<&mut OpLog>,
) -> Result<RestoreReport> {
    let manifest = load_backup_manifest(backup_dir)?;
    let target = TargetImage::open(target_path)?;
    if target.size != manifest.target_size_bytes {
        return Err(ExecError::Backup(format!(
            "target size {} does not match backup size {}",
            target.size, manifest.target_size_bytes
        )));
    }

    // Verify every backup file before touching a single byte of target.
    let mut verified_inputs = Vec::new();
    for region in &manifest.regions {
        if region.file.contains('/') || region.file.contains('\\') || region.file == ".." {
            return Err(ExecError::Media(MediaError::UnsafePath {
                path: backup_dir.join(&region.file),
                reason: "backup region filename must be a plain file name".into(),
            }));
        }
        let path = backup_dir.join(&region.file);
        let input = open_regular_input(&path)?;
        if input.size != region.len {
            return Err(ExecError::Backup(format!(
                "backup file {} is {} bytes, expected {}",
                region.file, input.size, region.len
            )));
        }
        let actual =
            sha256_range(&input.file, 0, region.len).map_err(|e| ExecError::io(&path, e))?;
        if actual != region.sha256 {
            return Err(ExecError::Backup(format!(
                "backup file {} digest mismatch: expected {}, found {}",
                region.file, region.sha256, actual
            )));
        }
        let end = region
            .offset
            .checked_add(region.len)
            .ok_or_else(|| ExecError::Backup(format!("region {} overflows offset", region.name)))?;
        if end > target.size {
            return Err(ExecError::Backup(format!(
                "region {} exceeds target size",
                region.name
            )));
        }
        verified_inputs.push((region, input));
    }

    let mut log = log;
    if let Some(l) = log.as_deref_mut() {
        l.record(
            "restore",
            "start",
            format!(
                "restoring {} verified region(s) from {}",
                verified_inputs.len(),
                backup_dir.display()
            ),
        )?;
    }

    for (region, input) in &verified_inputs {
        copy_range_verbatim(&input.file, 0, &target.file, region.offset, region.len)
            .map_err(|e| ExecError::io(&target.path, e))?;
        if let Some(l) = log.as_deref_mut() {
            l.record(
                "restore-region",
                "ok",
                format!("restored {} ({} bytes)", region.name, region.len),
            )?;
        }
    }
    target
        .file
        .sync_all()
        .map_err(|e| ExecError::io(&target.path, e))?;

    for region in &manifest.regions {
        let actual = sha256_range(&target.file, region.offset, region.len)
            .map_err(|e| ExecError::io(&target.path, e))?;
        if actual != region.sha256 {
            return Err(ExecError::Verify(format!(
                "restored region {} digest mismatch: expected {}, found {}",
                region.name, region.sha256, actual
            )));
        }
    }

    let disk = sbm_plan::discover(target_path)?;
    if disk.table.table_sha256 != manifest.table_sha256 {
        return Err(ExecError::Verify(format!(
            "restored partition table sha256 {} != backup {}",
            disk.table.table_sha256, manifest.table_sha256
        )));
    }
    if let (Some(partuuid), Some(expected_fp)) = (&manifest.esp_partuuid, &manifest.esp_fingerprint)
    {
        let esp = disk
            .partition(partuuid)
            .and_then(|p| p.esp.as_ref())
            .ok_or_else(|| ExecError::Verify(format!("restored ESP {partuuid} not readable")))?;
        if esp.fingerprint != *expected_fp {
            return Err(ExecError::Verify(format!(
                "restored ESP fingerprint {} != backup {}",
                esp.fingerprint, expected_fp
            )));
        }
    }
    if let Some(l) = log {
        l.record(
            "restore",
            "ok",
            "target restored and verified against backup.json",
        )?;
    }
    Ok(RestoreReport {
        plan_id: manifest.plan_id,
        target_stable_id: manifest.target_stable_id,
        table_sha256: disk.table.table_sha256,
        regions_restored: manifest.regions.len(),
    })
}
