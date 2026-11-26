//! Safe handle to a writable target disk image file.
//!
//! Only existing, ordinary non-symlink files are accepted. Device paths,
//! raw-disk namespaces, directories, FIFOs, sockets, block/char devices and
//! symlinks are rejected before and after `open` (checking `dev`/`ino` match
//! on Unix so a path swap between `lstat` and `open` is caught).

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use sbm_media::MediaError;
use sbm_media::safety::reject_device_path;

use crate::error::{ExecError, Result};

#[cfg(unix)]
fn same_object(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_object(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

fn describe(meta: &std::fs::Metadata) -> &'static str {
    let kind = meta.file_type();
    if kind.is_symlink() {
        return "symbolic link";
    }
    if kind.is_dir() {
        return "directory";
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if kind.is_block_device() {
            return "block device";
        }
        if kind.is_char_device() {
            return "character device";
        }
        if kind.is_fifo() {
            return "FIFO";
        }
        if kind.is_socket() {
            return "socket";
        }
    }
    if kind.is_file() {
        return "regular file";
    }
    "special file"
}

fn unsafe_path(path: &Path, reason: impl Into<String>) -> ExecError {
    ExecError::Media(MediaError::UnsafePath {
        path: path.to_path_buf(),
        reason: reason.into(),
    })
}

#[derive(Debug)]
pub struct TargetImage {
    pub file: File,
    pub path: PathBuf,
    pub size: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl TargetImage {
    /// Open an existing ordinary image file read-write without creating or
    /// truncating it.
    pub fn open(path: &Path) -> Result<Self> {
        reject_device_path(path)?;
        let link_meta = std::fs::symlink_metadata(path).map_err(|e| ExecError::io(path, e))?;
        if !link_meta.file_type().is_file() {
            return Err(unsafe_path(
                path,
                format!(
                    "{} is not accepted; execution targets only existing regular image files",
                    describe(&link_meta)
                ),
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| ExecError::io(path, e))?;
        let meta = file.metadata().map_err(|e| ExecError::io(path, e))?;
        if !meta.file_type().is_file() || !same_object(&link_meta, &meta) {
            return Err(unsafe_path(path, "file changed while it was being opened"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(TargetImage {
                file,
                path: path.to_path_buf(),
                size: meta.len(),
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(TargetImage {
                file,
                path: path.to_path_buf(),
                size: meta.len(),
            })
        }
    }

    /// True if this target aliases another open file (e.g. the source medium).
    pub fn same_file_as(&self, other: &File, other_path: &Path) -> Result<bool> {
        let meta = other.metadata().map_err(|e| ExecError::io(other_path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(self.dev == meta.dev() && self.ino == meta.ino())
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            let a = self.path.canonicalize().ok();
            let b = other_path.canonicalize().ok();
            Ok(a.is_some() && a == b)
        }
    }
}

/// Copy `len` bytes verbatim (including zero runs) from `src` to `dst`.
///
/// Unlike `sbm_media::io::copy_range`, this never skips zero chunks, because
/// target unallocated regions or restored regions may hold non-zero stale
/// bytes that must be overwritten.
pub fn copy_range_verbatim(
    src: &File,
    src_offset: u64,
    dst: &File,
    dst_offset: u64,
    len: u64,
) -> std::io::Result<()> {
    const CHUNK: usize = 1024 * 1024;
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < len {
        let take = (len - done).min(CHUNK as u64) as usize;
        sbm_media::io::read_at(src, src_offset + done, &mut buf[..take])?;
        sbm_media::io::write_at(dst, dst_offset + done, &buf[..take])?;
        done += take as u64;
    }
    Ok(())
}
