use std::path::PathBuf;

use sbm_media::MediaError;

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error(transparent)]
    Media(#[from] MediaError),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("preflight rejected: {0}")]
    Preflight(String),
    #[error("backup failed: {0}")]
    Backup(String),
    #[error("ESP edit failed: {0}")]
    Fat(String),
    #[error("post-verification failed: {0}")]
    Verify(String),
    #[error("injected {kind} fault at {step}")]
    FaultInjected { step: String, kind: String },
    #[error("execution failed ({cause}) and automatic rollback also failed ({rollback})")]
    RollbackFailed { cause: String, rollback: String },
}

pub type Result<T> = std::result::Result<T, ExecError>;

impl ExecError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        ExecError::Io {
            path: path.into(),
            source,
        }
    }
}
