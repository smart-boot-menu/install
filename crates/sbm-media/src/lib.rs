//! File-only assembly, validation and inspection of Smart Boot Menu media.
//!
//! Nothing in this crate opens a device node. Inputs must be regular files
//! (see [`safety`]); outputs are written to staged files and renamed into
//! place only after [`verify::verify_image`] accepts them.

pub mod assemble;
pub mod core_input;
pub mod erofs;
pub mod error;
pub mod esp;
pub mod fixture;
pub mod gpt;
pub mod inspect;
pub mod io;
pub mod lock;
pub mod metadata;
pub mod pe;
pub mod profile;
pub mod safety;
pub mod verify;
pub mod verity;

pub use error::{MediaError, Result};
pub use profile::{DistributionProfile, MediaTarget, ProfilePreset};

/// Unit-test scratch space. It lives under the workspace `target/`, never in
/// the system temporary directory, so every test artifact stays inside the
/// repository (and out of git).
#[cfg(test)]
pub(crate) mod scratch {
    use std::path::PathBuf;

    pub fn root() -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-scratch");
        std::fs::create_dir_all(&dir).expect("scratch root");
        dir
    }

    pub fn dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("sbm-media-")
            .tempdir_in(root())
            .expect("scratch dir")
    }

    pub fn file() -> std::fs::File {
        tempfile::tempfile_in(root()).expect("scratch file")
    }
}
