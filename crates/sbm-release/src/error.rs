use std::path::PathBuf;

use sbm_exec::ExecError;
use sbm_media::MediaError;

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error(transparent)]
    Media(#[from] MediaError),
    #[error(transparent)]
    Exec(#[from] ExecError),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TUF: {0}")]
    Tuf(String),
    #[error("key scope rejected: {0}")]
    KeyScope(String),
    #[error("compatibility check failed: {0}")]
    Compat(String),
    #[error("A/B update failed: {0}")]
    Update(String),
    #[error("A/B rollback failed: {0}")]
    Rollback(String),
}

pub type Result<T> = std::result::Result<T, ReleaseError>;

impl ReleaseError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        ReleaseError::Io {
            path: path.into(),
            source,
        }
    }
}
