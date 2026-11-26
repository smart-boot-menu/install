//! Image-file-only executor, backup/restore and operation log for Smart Boot
//! Menu install and uninstall plans.
//!
//! Nothing in this crate opens a block or character device, raw-disk path,
//! symlink or firmware variable. Every write targets an existing ordinary disk
//! image file and is preceded by a verified backup and an fsynced JSONL log.

pub mod backup;
pub mod error;
pub mod fault;
pub mod install;
pub mod oplog;
pub mod target;
pub mod uninstall;

pub use backup::{BACKUP_SCHEMA, BackupManifest, RestoreReport, restore};
pub use error::{ExecError, Result};
pub use fault::{FaultInjection, FaultPoint};
pub use install::{InstallExecOptions, InstallReport, execute_install};
pub use oplog::{LogEntry, OPLOG_SCHEMA, OpLog};
pub use target::TargetImage;
pub use uninstall::{UninstallExecOptions, UninstallReport, execute_uninstall};
