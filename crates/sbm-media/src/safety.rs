//! Path guards shared by every crate that touches bytes.
//!
//! The packer, the planner and the executor only ever operate on ordinary
//! files. Device nodes, raw-disk namespaces, symlinks and anything else that
//! could alias real hardware is rejected before it is opened. The checks run
//! before `open` (on the link itself) and again on the opened handle, so a
//! path swapped between the two calls is still caught.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::error::{MediaError, Result};

/// Prefixes that name block or character devices on the supported hosts.
const DEVICE_PREFIXES: &[&str] = &[
    "/dev/",
    "/devices/",
    "/sys/",
    "/proc/",
    r"\\.\",
    r"\\?\GLOBALROOT",
    "//./",
];

/// Substrings that identify raw Windows disk or volume objects in
/// backslash-style paths.
const DEVICE_MARKERS: &[&str] = &["\\harddisk", "\\device\\", "\\cdrom", "volume{"];

fn unsafe_path(path: &Path, reason: impl Into<String>) -> MediaError {
    MediaError::UnsafePath {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// True for a device namespace root (`/dev`) or anything below one.
fn in_device_namespace(lower: &str) -> bool {
    DEVICE_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p) || (p.ends_with('/') && lower == p.trim_end_matches('/')))
}

/// Reject names that point into device namespaces, regardless of whether
/// they exist on this host.
pub fn reject_device_path(path: &Path) -> Result<()> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if in_device_namespace(&lower) {
        return Err(unsafe_path(path, "device namespaces are never opened"));
    }
    if lower.contains("physicaldrive")
        || (lower.contains('\\') && DEVICE_MARKERS.iter().any(|m| lower.contains(m)))
    {
        return Err(unsafe_path(
            path,
            "raw disk and volume objects are never opened",
        ));
    }
    if let Ok(canonical) = path.canonicalize()
        && in_device_namespace(&canonical.to_string_lossy().to_ascii_lowercase())
    {
        return Err(unsafe_path(path, "resolves into a device namespace"));
    }
    Ok(())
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

#[cfg(unix)]
fn same_object(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_object(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

/// Identity of an opened regular file, used to prove that an output never
/// aliases one of the inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    path: PathBuf,
}

impl FileIdentity {
    fn of(path: &Path, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
                path: path.to_path_buf(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            FileIdentity {
                path: path.canonicalize().unwrap_or_else(|_| path.to_path_buf()),
            }
        }
    }
}

/// An input that has been proven to be an ordinary file.
#[derive(Debug)]
pub struct RegularInput {
    pub file: File,
    pub size: u64,
    pub identity: FileIdentity,
}

/// Open `path` read-only after proving it is a regular file and not a link.
pub fn open_regular_input(path: &Path) -> Result<RegularInput> {
    reject_device_path(path)?;
    let link_meta = std::fs::symlink_metadata(path).map_err(|e| MediaError::io(path, e))?;
    if !link_meta.file_type().is_file() {
        return Err(unsafe_path(
            path,
            format!(
                "{} is not accepted; inputs must be regular files",
                describe(&link_meta)
            ),
        ));
    }
    let file = File::open(path).map_err(|e| MediaError::io(path, e))?;
    let meta = file.metadata().map_err(|e| MediaError::io(path, e))?;
    if !meta.file_type().is_file() || !same_object(&link_meta, &meta) {
        return Err(unsafe_path(path, "file changed while it was being opened"));
    }
    Ok(RegularInput {
        file,
        size: meta.len(),
        identity: FileIdentity::of(path, &meta),
    })
}

/// Inspect an existing path without opening it for writing.
pub fn require_regular_file(path: &Path) -> Result<u64> {
    Ok(open_regular_input(path)?.size)
}

/// An output that is written to a sibling `.partial` file and renamed into
/// place only after every check passes. Dropping it without `commit`
/// removes the partial file.
#[derive(Debug)]
pub struct StagedOutput {
    pub file: File,
    final_path: PathBuf,
    partial_path: PathBuf,
    committed: bool,
}

impl StagedOutput {
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    pub fn partial_path(&self) -> &Path {
        &self.partial_path
    }

    pub fn commit(mut self) -> Result<PathBuf> {
        self.file
            .sync_all()
            .map_err(|e| MediaError::io(&self.partial_path, e))?;
        // Re-check the destination right before the rename.
        check_output_destination(&self.final_path)?;
        std::fs::rename(&self.partial_path, &self.final_path)
            .map_err(|e| MediaError::io(&self.final_path, e))?;
        self.committed = true;
        Ok(self.final_path.clone())
    }
}

impl Drop for StagedOutput {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.partial_path);
        }
    }
}

fn check_output_destination(path: &Path) -> Result<()> {
    reject_device_path(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(meta) => Err(unsafe_path(
            path,
            format!("refusing to replace a {}", describe(&meta)),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(MediaError::io(path, e)),
    }
}

/// Create a staged output next to `path`. The destination must be absent or
/// an ordinary file, and its parent must be an existing directory.
pub fn create_staged_output(path: &Path, inputs: &[&FileIdentity]) -> Result<StagedOutput> {
    check_output_destination(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = std::fs::metadata(parent).map_err(|e| MediaError::io(parent, e))?;
    if !parent_meta.is_dir() {
        return Err(unsafe_path(path, "parent is not a directory"));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let existing = FileIdentity::of(path, &meta);
        if inputs.iter().any(|input| **input == existing) {
            return Err(unsafe_path(
                path,
                "output would overwrite one of the inputs",
            ));
        }
    }
    let name = path
        .file_name()
        .ok_or_else(|| unsafe_path(path, "output has no file name"))?;
    let mut partial_name = name.to_os_string();
    partial_name.push(format!(".partial-{}", std::process::id()));
    let partial_path = parent.join(partial_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&partial_path)
        .map_err(|e| MediaError::io(&partial_path, e))?;
    Ok(StagedOutput {
        file,
        final_path: path.to_path_buf(),
        partial_path,
        committed: false,
    })
}

/// Write `bytes` to `path` through a staged output.
pub fn write_small_output(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    use std::io::Write;
    let mut out = create_staged_output(path, &[])?;
    out.file
        .write_all(bytes)
        .map_err(|e| MediaError::io(out.partial_path(), e))?;
    out.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_namespaces_are_rejected_by_name() {
        for path in [
            "/dev",
            "/sys",
            "/proc",
            "/dev/disk0",
            "/dev/rdisk2",
            "/dev/sda",
            "/dev/nvme0n1",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\Harddisk0\Partition1",
            "C:/foo/PhysicalDrive1",
        ] {
            assert!(reject_device_path(Path::new(path)).is_err(), "{path}");
        }
        assert!(reject_device_path(Path::new("build/out/sbm.raw")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn character_devices_and_symlinks_are_not_inputs() {
        let dir = crate::scratch::dir();
        let link = dir.path().join("null-link");
        std::os::unix::fs::symlink("/dev/null", &link).expect("symlink");
        let err = open_regular_input(&link).expect_err("symlink accepted");
        assert!(err.to_string().contains("symbolic link") || err.to_string().contains("device"));
        assert!(open_regular_input(Path::new("/dev/null")).is_err());
        assert!(open_regular_input(dir.path()).is_err());
        let dev_link = dir.path().join("dev-link");
        std::os::unix::fs::symlink("/dev", &dev_link).expect("symlink");
        assert!(reject_device_path(&dev_link).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn outputs_never_replace_links_or_inputs() {
        let dir = crate::scratch::dir();
        let input_path = dir.path().join("input.raw");
        std::fs::write(&input_path, b"input").expect("write");
        let input = open_regular_input(&input_path).expect("input");
        assert!(create_staged_output(&input_path, &[&input.identity]).is_err());

        let link = dir.path().join("out.raw");
        std::os::unix::fs::symlink("/dev/null", &link).expect("symlink");
        assert!(create_staged_output(&link, &[]).is_err());
        assert!(create_staged_output(Path::new("/dev/disk9"), &[]).is_err());
    }

    #[test]
    fn staged_output_is_removed_unless_committed() {
        let dir = crate::scratch::dir();
        let path = dir.path().join("x.bin");
        let partial = {
            let out = create_staged_output(&path, &[]).expect("stage");
            out.partial_path().to_path_buf()
        };
        assert!(!partial.exists());
        assert!(!path.exists());
        write_small_output(&path, b"ok").expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"ok");
    }
}
