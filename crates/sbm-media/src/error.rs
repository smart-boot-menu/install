use std::path::PathBuf;

/// Every failure is fatal. The packer never emits a partial or "best effort"
/// candidate: a rejected input stops the build before any output is renamed
/// into place.
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("unsafe path {path}: {reason}")]
    UnsafePath { path: PathBuf, reason: String },
    #[error("invalid GPT in {what}: {reason}")]
    Gpt { what: String, reason: String },
    #[error("invalid PE image {what}: {reason}")]
    Pe { what: String, reason: String },
    #[error("invalid dm-verity data in {what}: {reason}")]
    Verity { what: String, reason: String },
    #[error("invalid FAT filesystem in {what}: {reason}")]
    Fat { what: String, reason: String },
    #[error("input {what} rejected: {reason}")]
    Input { what: String, reason: String },
    #[error("digest mismatch for {what}: expected {expected}, found {actual}")]
    Digest {
        what: String,
        expected: String,
        actual: String,
    },
    #[error("lock file {path}: {reason}")]
    Lock { path: PathBuf, reason: String },
    #[error("layout: {0}")]
    Layout(String),
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, MediaError>;

impl MediaError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        MediaError::Io {
            path: path.into(),
            source,
        }
    }

    pub fn input(what: impl Into<String>, reason: impl Into<String>) -> Self {
        MediaError::Input {
            what: what.into(),
            reason: reason.into(),
        }
    }
}
