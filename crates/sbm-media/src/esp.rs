//! Deterministic FAT32 EFI System Partition creation and read-only access.
//!
//! The filesystem is formatted and filled through a bounded [`Slice`] of
//! the output image, so the FAT library can never address bytes outside
//! the ESP. Volume ID, label and every timestamp come from the build inputs
//! and `SOURCE_DATE_EPOCH`, never from the clock.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};

pub use fatfs::FatType;
use fatfs::{FileSystem, FormatVolumeOptions, FsOptions, TimeProvider};
use serde::Serialize;

use crate::error::{MediaError, Result};
use crate::io::{MIB, Slice, sha256_hex};

pub const CLUSTER: u32 = 4096;
/// Cluster size for 256..260 MiB FAT32 volumes so data cluster count stays well
/// above Microsoft FATGEN103's 65,525-cluster FAT32 minimum (~130k clusters at 256 MiB).
pub const COMPACT_FAT32_CLUSTER: u32 = 2048;
/// Threshold at which 4 KiB clusters exceed the 65,525-cluster FAT32 minimum.
pub const FAT32_4K_CLUSTER_MIN_BYTES: u64 = 260 * MIB;
/// Minimum ESP size for architecture-specific media (Spec 03 §9).
pub const MIN_SINGLE_ARCH_ESP_BYTES: u64 = 256 * MIB;
/// Minimum ESP size for optional experimental dual-architecture media (Spec 03 §9).
pub const MIN_DUAL_ARCH_ESP_BYTES: u64 = 512 * MIB;
/// Legacy default minimum ESP size (512 MiB, dual-architecture floor).
pub const MIN_ESP_BYTES: u64 = MIN_DUAL_ARCH_ESP_BYTES;
/// Mandatory free space on every assembled ESP after writing payload + manifests.
pub const MIN_FREE_BYTES: u64 = 64 * MIB;

#[derive(Debug)]
pub struct FixedTime {
    when: fatfs::DateTime,
}

impl TimeProvider for FixedTime {
    fn get_current_date(&self) -> fatfs::Date {
        self.when.date
    }
    fn get_current_date_time(&self) -> fatfs::DateTime {
        self.when
    }
}

/// Convert Unix seconds to a FAT timestamp (UTC), clamped to FAT's range.
pub fn fat_datetime(unix: i64) -> fatfs::DateTime {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let (year, month, day, secs) = if year < 1980 {
        (1980, 1, 1, 0)
    } else if year > 2107 {
        (2107, 12, 31, 86_399)
    } else {
        (year, month, day, secs)
    };
    fatfs::DateTime {
        date: fatfs::Date {
            year: year as u16,
            month: month as u16,
            day: day as u16,
        },
        time: fatfs::Time {
            hour: (secs / 3600) as u16,
            min: (secs % 3600 / 60) as u16,
            sec: (secs % 60) as u16,
            millis: 0,
        },
    }
}

/// A FAT time provider pinned to `unix` (normally SOURCE_DATE_EPOCH), so
/// timestamps never depend on the wall clock.
pub fn time_provider(unix: i64) -> &'static FixedTime {
    // fatfs 0.3 requires a 'static provider. One small allocation per
    // filesystem build is leaked deliberately.
    Box::leak(Box::new(FixedTime {
        when: fat_datetime(unix),
    }))
}

pub fn fat_err(what: &str, reason: impl std::fmt::Display) -> MediaError {
    MediaError::Fat {
        what: what.into(),
        reason: reason.to_string(),
    }
}

/// Contents to place on a new ESP. Paths use `/` and are relative to the
/// volume root, e.g. `EFI/BOOT/BOOTX64.EFI`.
#[derive(Debug, Default, Clone)]
pub struct EspContents {
    pub dirs: Vec<String>,
    pub files: BTreeMap<String, Vec<u8>>,
}

impl EspContents {
    pub fn add_file(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_string(), bytes);
    }

    pub fn add_dir(&mut self, path: &str) {
        if !self.dirs.iter().any(|d| d == path) {
            self.dirs.push(path.to_string());
        }
    }

    pub fn payload_bytes(&self) -> u64 {
        self.files.values().map(|b| b.len() as u64).sum()
    }

    /// Every directory implied by the files and explicit dirs, parents
    /// first, in a stable order.
    fn all_dirs(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        let mut add_parents = |path: &str, include_self: bool| {
            let parts: Vec<&str> = path.split('/').collect();
            let upto = if include_self {
                parts.len()
            } else {
                parts.len() - 1
            };
            for i in 1..=upto {
                set.insert(parts[..i].join("/"));
            }
        };
        for dir in &self.dirs {
            add_parents(dir, true);
        }
        for file in self.files.keys() {
            add_parents(file, false);
        }
        let mut dirs: Vec<String> = set.into_iter().collect();
        dirs.sort_by_key(|d| (d.matches('/').count(), d.clone()));
        dirs
    }
}

/// ESP size: at least `min_esp_bytes` and at least [`MIN_FREE_BYTES`] free
/// after the payload plus FAT32 metadata overhead, rounded to whole MiB.
pub fn esp_size_for_min(payload: u64, file_count: usize, min_esp_bytes: u64) -> u64 {
    let cluster = u64::from(cluster_size_for(min_esp_bytes));
    let clusters = |n: u64| n.div_ceil(cluster) * cluster;
    let data = clusters(payload) + file_count as u64 * cluster;
    // Two FAT32 tables (4 bytes/cluster each), reserved sectors, and root/subdirectories.
    let needed = data + MIN_FREE_BYTES + 4 * MIB;
    let with_fat = needed + 2 * (needed / cluster) * 4;
    crate::io::align_up(with_fat.max(min_esp_bytes), MIB)
}

/// ESP size using the dual-architecture 512 MiB floor.
pub fn esp_size_for(payload: u64, file_count: usize) -> u64 {
    esp_size_for_min(payload, file_count, MIN_ESP_BYTES)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspReport {
    pub fat_type: String,
    pub volume_id: String,
    pub volume_label: String,
    pub cluster_size: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub files: Vec<EspFile>,
    pub dirs: Vec<String>,
}

impl EspReport {
    pub fn file(&self, path: &str) -> Option<&EspFile> {
        self.files
            .iter()
            .find(|f| f.path.eq_ignore_ascii_case(path))
    }
}

/// Choose a deterministic FAT32 cluster size for a volume of `len` bytes.
///
/// Volumes `>= 260 MiB` use 4 KiB clusters (`>= 66,000` clusters); 256 MiB
/// architecture-specific ESPs use 2 KiB clusters (`~130,000` clusters) so the
/// volume is unambiguously FAT32 per Microsoft FATGEN103 (`>= 65,525` clusters).
pub fn cluster_size_for(len: u64) -> u32 {
    if len >= FAT32_4K_CLUSTER_MIN_BYTES {
        CLUSTER
    } else {
        COMPACT_FAT32_CLUSTER
    }
}

/// Format `len` bytes at `offset` of `image` as FAT32 and write `contents`.
pub fn build(
    image: &File,
    offset: u64,
    len: u64,
    volume_id: u32,
    label: &str,
    unix_time: i64,
    contents: &EspContents,
) -> Result<EspReport> {
    format_with(
        image,
        offset,
        len,
        FatType::Fat32,
        cluster_size_for(len),
        volume_id,
        label,
        unix_time,
        contents,
    )
}

/// Format with an explicit FAT type and cluster size. The packer always
/// uses [`build`]; smaller FAT16 volumes exist only to model other systems'
/// ESPs in tests.
#[allow(clippy::too_many_arguments)]
pub fn format_with(
    image: &File,
    offset: u64,
    len: u64,
    fat_type: FatType,
    cluster: u32,
    volume_id: u32,
    label: &str,
    unix_time: i64,
    contents: &EspContents,
) -> Result<EspReport> {
    let what = "ESP";
    let mut label_bytes = [b' '; 11];
    for (i, b) in label.bytes().take(11).enumerate() {
        label_bytes[i] = b.to_ascii_uppercase();
    }
    let slice = Slice::writable(image, offset, len);
    fatfs::format_volume(
        slice,
        FormatVolumeOptions::new()
            .fat_type(fat_type)
            .bytes_per_cluster(cluster)
            .bytes_per_sector(512)
            .fats(2)
            .volume_id(volume_id)
            .volume_label(label_bytes),
    )
    .map_err(|e| fat_err(what, format!("format: {e}")))?;
    {
        let options = FsOptions::new()
            .update_accessed_date(false)
            .time_provider(time_provider(unix_time));
        let fs = FileSystem::new(Slice::writable(image, offset, len), options)
            .map_err(|e| fat_err(what, format!("mount: {e}")))?;
        {
            let root = fs.root_dir();
            for dir in contents.all_dirs() {
                root.create_dir(&dir)
                    .map_err(|e| fat_err(what, format!("mkdir {dir}: {e}")))?;
            }
            for (path, bytes) in &contents.files {
                let mut f = root
                    .create_file(path)
                    .map_err(|e| fat_err(what, format!("create {path}: {e}")))?;
                f.truncate()
                    .map_err(|e| fat_err(what, format!("truncate {path}: {e}")))?;
                f.write_all(bytes)
                    .map_err(|e| fat_err(what, format!("write {path}: {e}")))?;
                f.flush()
                    .map_err(|e| fat_err(what, format!("flush {path}: {e}")))?;
            }
        }
        fs.unmount()
            .map_err(|e| fat_err(what, format!("unmount: {e}")))?;
    }
    let report = read_report(image, offset, len, what)?;
    for (path, bytes) in &contents.files {
        let found = report
            .file(path)
            .ok_or_else(|| fat_err(what, format!("{path} missing after write")))?;
        if found.sha256 != sha256_hex(bytes) || found.size != bytes.len() as u64 {
            return Err(fat_err(what, format!("{path} read back differently")));
        }
    }
    Ok(report)
}

fn mount_read_only<'a>(
    image: &'a File,
    offset: u64,
    len: u64,
    what: &str,
) -> Result<FileSystem<Slice<'a>>> {
    let options = FsOptions::new().update_accessed_date(false);
    FileSystem::new(Slice::read_only(image, offset, len), options)
        .map_err(|e| fat_err(what, format!("mount: {e}")))
}

fn walk<T: fatfs::ReadWriteSeek>(
    dir: &fatfs::Dir<'_, T>,
    prefix: &str,
    depth: usize,
    files: &mut Vec<EspFile>,
    dirs: &mut Vec<String>,
    what: &str,
) -> Result<()> {
    if depth > 16 {
        return Err(fat_err(what, "directory nesting deeper than 16"));
    }
    for entry in dir.iter() {
        let entry = entry.map_err(|e| fat_err(what, format!("readdir {prefix}: {e}")))?;
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if entry.is_dir() {
            dirs.push(path.clone());
            walk(&entry.to_dir(), &path, depth + 1, files, dirs, what)?;
        } else {
            let mut hasher = sha2::Sha256::new();
            let mut f = entry.to_file();
            let mut buf = vec![0u8; 1024 * 1024];
            let mut size = 0u64;
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|e| fat_err(what, format!("read {path}: {e}")))?;
                if n == 0 {
                    break;
                }
                sha2::Digest::update(&mut hasher, &buf[..n]);
                size += n as u64;
            }
            if size != entry.len() {
                return Err(fat_err(what, format!("{path}: short read")));
            }
            files.push(EspFile {
                path,
                size,
                sha256: hex::encode(sha2::Digest::finalize(hasher)),
            });
        }
    }
    Ok(())
}

use sha2::Digest as _;

/// List every file with its SHA-256, without writing to the image.
pub fn read_report(image: &File, offset: u64, len: u64, what: &str) -> Result<EspReport> {
    let fs = mount_read_only(image, offset, len, what)?;
    let stats = fs
        .stats()
        .map_err(|e| fat_err(what, format!("stats: {e}")))?;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    walk(&fs.root_dir(), "", 0, &mut files, &mut dirs, what)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    dirs.sort();
    let fat_type = match fs.fat_type() {
        FatType::Fat12 => "FAT12",
        FatType::Fat16 => "FAT16",
        FatType::Fat32 => "FAT32",
    };
    let report = EspReport {
        fat_type: fat_type.into(),
        volume_id: format!("{:08X}", fs.volume_id()),
        volume_label: fs.volume_label().trim_end().to_string(),
        cluster_size: stats.cluster_size(),
        total_bytes: u64::from(stats.total_clusters()) * u64::from(stats.cluster_size()),
        free_bytes: u64::from(stats.free_clusters()) * u64::from(stats.cluster_size()),
        files,
        dirs,
    };
    drop(fs);
    Ok(report)
}

/// Read one file from a FAT volume. Returns `Ok(None)` if it is absent.
pub fn read_file(
    image: &File,
    offset: u64,
    len: u64,
    path: &str,
    limit: u64,
    what: &str,
) -> Result<Option<Vec<u8>>> {
    let fs = mount_read_only(image, offset, len, what)?;
    let root = fs.root_dir();
    let mut f = match root.open_file(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fat_err(what, format!("open {path}: {e}"))),
    };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| fat_err(what, format!("read {path}: {e}")))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > limit {
            return Err(fat_err(what, format!("{path} exceeds {limit} bytes")));
        }
    }
    drop(f);
    drop(root);
    drop(fs);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_converts_to_fat_time() {
        let t = fat_datetime(1_795_651_200);
        assert_eq!((t.date.year, t.date.month, t.date.day), (2026, 11, 26));
        assert_eq!((t.time.hour, t.time.min, t.time.sec), (0, 0, 0));
        let early = fat_datetime(0);
        assert_eq!(early.date.year, 1980);
    }

    #[test]
    fn sizing_keeps_minimum_and_headroom() {
        assert_eq!(esp_size_for(10 * MIB, 6), MIN_ESP_BYTES);
        assert_eq!(
            esp_size_for_min(78 * MIB, 5, MIN_SINGLE_ARCH_ESP_BYTES),
            MIN_SINGLE_ARCH_ESP_BYTES
        );
        let big = esp_size_for_min(220 * MIB, 5, MIN_SINGLE_ARCH_ESP_BYTES);
        assert!(big >= 220 * MIB + MIN_FREE_BYTES);
        assert_eq!(big % MIB, 0);
        let huge = esp_size_for(600 * MIB, 6);
        assert!(huge >= 600 * MIB + MIN_FREE_BYTES);
        assert_eq!(huge % MIB, 0);
    }

    fn build_once(contents: &EspContents, len: u64) -> (String, EspReport) {
        let file = crate::scratch::file();
        file.set_len(len).expect("len");
        let report =
            build(&file, 0, len, 0x5342_4D31, "SBM", 1_795_651_200, contents).expect("build");
        (crate::io::sha256_file(&file).expect("hash"), report)
    }

    #[test]
    fn build_is_deterministic_and_readable() {
        let mut contents = EspContents::default();
        contents.add_file("EFI/BOOT/BOOTX64.EFI", vec![1u8; 5000]);
        contents.add_file(
            "EFI/sbm/recovery/slot-a/sbm-core-x86_64.efi",
            vec![2u8; 70_000],
        );
        contents.add_dir("EFI/sbm/state");
        let (a, report) = build_once(&contents, MIN_SINGLE_ARCH_ESP_BYTES);
        let (b, _) = build_once(&contents, MIN_SINGLE_ARCH_ESP_BYTES);
        assert_eq!(a, b);
        assert_eq!(report.fat_type, "FAT32");
        assert_eq!(report.volume_id, "53424D31");
        assert!(report.free_bytes >= MIN_FREE_BYTES);
        assert!(report.dirs.iter().any(|d| d == "EFI/sbm/state"));
        let core = report
            .file("EFI/sbm/recovery/slot-a/sbm-core-x86_64.efi")
            .expect("core");
        assert_eq!(core.size, 70_000);
    }
}
