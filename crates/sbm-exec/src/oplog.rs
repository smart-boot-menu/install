//! Append-only JSONL operation log, fsynced on every record.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use sbm_media::MediaError;
use sbm_media::safety::reject_device_path;

use crate::error::{ExecError, Result};

pub const OPLOG_SCHEMA: &str = "sbm-install.oplog.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub schema: String,
    pub seq: u64,
    pub plan_id: String,
    pub action: String,
    pub step: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug)]
pub struct OpLog {
    file: File,
    path: PathBuf,
    plan_id: String,
    action: String,
    seq: u64,
}

impl OpLog {
    pub fn open(path: &Path, plan_id: &str, action: &str) -> Result<Self> {
        reject_device_path(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && !meta.file_type().is_file()
        {
            return Err(ExecError::Media(MediaError::UnsafePath {
                path: path.to_path_buf(),
                reason: "operation log path must be a regular file".into(),
            }));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| ExecError::io(parent, e))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| ExecError::io(path, e))?;
        let meta = file.metadata().map_err(|e| ExecError::io(path, e))?;
        if !meta.file_type().is_file() {
            return Err(ExecError::Media(MediaError::UnsafePath {
                path: path.to_path_buf(),
                reason: "operation log path is not a regular file".into(),
            }));
        }
        Ok(OpLog {
            file,
            path: path.to_path_buf(),
            plan_id: plan_id.into(),
            action: action.into(),
            seq: 0,
        })
    }

    pub fn record(&mut self, step: &str, status: &str, detail: impl Into<String>) -> Result<()> {
        self.seq += 1;
        let entry = LogEntry {
            schema: OPLOG_SCHEMA.into(),
            seq: self.seq,
            plan_id: self.plan_id.clone(),
            action: self.action.clone(),
            step: step.into(),
            status: status.into(),
            detail: detail.into(),
        };
        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .map_err(|e| ExecError::io(&self.path, e))?;
        self.file
            .flush()
            .map_err(|e| ExecError::io(&self.path, e))?;
        self.file
            .sync_data()
            .map_err(|e| ExecError::io(&self.path, e))?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
