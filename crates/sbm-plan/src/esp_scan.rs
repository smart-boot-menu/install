//! Read-only inspection of an existing EFI System Partition.
//!
//! The scan lists every file with its digest, recognises the boot loaders
//! other systems placed there, and reports whether Smart Boot Menu is
//! already present. The file list doubles as a fingerprint: the executor
//! refuses to run a plan if the ESP changed after planning.

use std::fs::File;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sbm_media::esp::{self, EspReport};
use sbm_media::metadata::{FileRecord, paths};
use sbm_media::pe;

use crate::receipt::{InstallReceipt, RECEIPT_PATH, RECEIPT_SCHEMA};

/// Binaries larger than this are listed but not parsed.
const PE_PARSE_LIMIT: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoaderKind {
    WindowsBootManager,
    WindowsOther,
    Shim,
    ShimHelper,
    Grub,
    SystemdBoot,
    Refind,
    LinuxUki,
    RemovableFallback,
    SbmMenu,
    SbmCore,
    Apple,
    Other,
}

impl LoaderKind {
    /// Loaders that belong to another operating system.
    pub fn is_foreign(self) -> bool {
        !matches!(self, LoaderKind::SbmMenu | LoaderKind::SbmCore)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loader {
    pub path: String,
    pub kind: LoaderKind,
    pub size: u64,
    pub sha256: String,
    /// PE machine as an architecture name, if the file parsed as PE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
    /// For the removable-media fallback: the loader it is a byte copy of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SbmPresence {
    /// No `EFI/sbm` directory.
    Absent,
    /// Installed by this tool; the receipt lists what it owns.
    Installed { receipt: Box<InstallReceipt> },
    /// The volume is an SBM boot medium built by the packer.
    Medium { files: Vec<String> },
    /// `EFI/sbm` exists but has no valid receipt: never touched.
    Foreign { files: Vec<String>, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspInspection {
    pub fat_type: String,
    pub volume_id: String,
    pub volume_label: String,
    pub cluster_size: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub files: Vec<FileRecord>,
    pub dirs: Vec<String>,
    /// SHA-256 over the sorted file list (path, size, digest) and dirs.
    pub fingerprint: String,
    pub loaders: Vec<Loader>,
    /// Boot Loader Specification entries (`loader/entries/*.conf`).
    pub bls_entries: Vec<String>,
    pub sbm: SbmPresence,
}

impl EspInspection {
    pub fn file(&self, path: &str) -> Option<&FileRecord> {
        self.files
            .iter()
            .find(|f| f.path.eq_ignore_ascii_case(path))
    }

    pub fn has_dir(&self, path: &str) -> bool {
        self.dirs.iter().any(|d| d.eq_ignore_ascii_case(path))
    }

    pub fn foreign_loaders(&self) -> impl Iterator<Item = &Loader> {
        self.loaders.iter().filter(|l| l.kind.is_foreign())
    }
}

fn lower(path: &str) -> String {
    path.to_ascii_lowercase()
}

pub fn under(path: &str, dir: &str) -> bool {
    let p = lower(path);
    let d = lower(dir);
    p.len() > d.len() && p.starts_with(&d) && p.as_bytes()[d.len()] == b'/'
}

/// Classify a `.efi` file by where it lives and what it is called.
pub fn classify_loader(path: &str) -> Option<LoaderKind> {
    let p = lower(path);
    if !p.ends_with(".efi") {
        return None;
    }
    let name = p.rsplit('/').next().unwrap_or(&p);
    let kind = if under(&p, "efi/sbm/recovery") {
        LoaderKind::SbmCore
    } else if under(&p, "efi/sbm") {
        LoaderKind::SbmMenu
    } else if p == "efi/microsoft/boot/bootmgfw.efi" {
        LoaderKind::WindowsBootManager
    } else if under(&p, "efi/microsoft") {
        LoaderKind::WindowsOther
    } else if under(&p, "efi/boot") && name.starts_with("boot") {
        LoaderKind::RemovableFallback
    } else if under(&p, "efi/apple") {
        LoaderKind::Apple
    } else if under(&p, "efi/linux") {
        LoaderKind::LinuxUki
    } else if under(&p, "efi/refind") || name.starts_with("refind") {
        LoaderKind::Refind
    } else if under(&p, "efi/systemd") || name.starts_with("systemd-boot") {
        LoaderKind::SystemdBoot
    } else if name.starts_with("shim") {
        LoaderKind::Shim
    } else if name.starts_with("mm") || name.starts_with("fb") {
        LoaderKind::ShimHelper
    } else if name.starts_with("grub") {
        LoaderKind::Grub
    } else {
        LoaderKind::Other
    };
    Some(kind)
}

fn arch_of(machine: u16) -> String {
    match machine {
        pe::MACHINE_X86_64 => "x86_64".into(),
        pe::MACHINE_AARCH64 => "aarch64".into(),
        0x014c => "ia32".into(),
        0x5064 => "riscv64".into(),
        other => format!("machine-{other:#06x}"),
    }
}

pub fn fingerprint(files: &[FileRecord], dirs: &[String]) -> String {
    let mut sorted: Vec<&FileRecord> = files.iter().collect();
    sorted.sort_by_key(|f| lower(&f.path));
    let mut dirs: Vec<String> = dirs.iter().map(|d| lower(d)).collect();
    dirs.sort();
    let mut h = Sha256::new();
    h.update(b"sbm-install.esp-fingerprint.v1\n");
    for f in sorted {
        h.update(lower(&f.path).as_bytes());
        h.update(b"\0");
        h.update(f.size.to_le_bytes());
        h.update(f.sha256.as_bytes());
        h.update(b"\n");
    }
    for d in dirs {
        h.update(b"dir\0");
        h.update(d.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

fn records(report: &EspReport) -> Vec<FileRecord> {
    report
        .files
        .iter()
        .map(|f| FileRecord {
            path: f.path.clone(),
            size: f.size,
            sha256: f.sha256.clone(),
        })
        .collect()
}

fn sbm_presence(image: &File, offset: u64, len: u64, files: &[FileRecord]) -> SbmPresence {
    let owned: Vec<String> = files
        .iter()
        .filter(|f| under(&f.path, "EFI/sbm"))
        .map(|f| f.path.clone())
        .collect();
    if owned.is_empty() {
        return SbmPresence::Absent;
    }
    if owned.iter().any(|p| p.eq_ignore_ascii_case(paths::MEDIA)) {
        return SbmPresence::Medium { files: owned };
    }
    let foreign = |reason: String| SbmPresence::Foreign {
        files: owned.clone(),
        reason,
    };
    if !owned.iter().any(|p| p.eq_ignore_ascii_case(RECEIPT_PATH)) {
        return foreign("no install receipt".into());
    }
    match esp::read_file(image, offset, len, RECEIPT_PATH, 1 << 20, "ESP") {
        Ok(Some(bytes)) => match serde_json::from_slice::<InstallReceipt>(&bytes) {
            Ok(r) if r.schema == RECEIPT_SCHEMA => SbmPresence::Installed {
                receipt: Box::new(r),
            },
            Ok(r) => foreign(format!("receipt schema {}", r.schema)),
            Err(e) => foreign(format!("receipt does not parse: {e}")),
        },
        Ok(None) => foreign("receipt vanished".into()),
        Err(e) => foreign(format!("receipt unreadable: {e}")),
    }
}

/// Inspect the FAT volume at `offset..offset+len` without writing to it.
pub fn inspect(image: &File, offset: u64, len: u64) -> sbm_media::Result<EspInspection> {
    let report = esp::read_report(image, offset, len, "ESP")?;
    let files = records(&report);
    let mut loaders = Vec::new();
    for f in &files {
        let Some(kind) = classify_loader(&f.path) else {
            continue;
        };
        let (arch, signed) = if f.size <= PE_PARSE_LIMIT {
            match esp::read_file(image, offset, len, &f.path, PE_PARSE_LIMIT, "ESP")? {
                Some(bytes) => match pe::parse(&bytes, &f.path) {
                    Ok(info) => (Some(arch_of(info.machine)), Some(info.signed)),
                    Err(_) => (None, None),
                },
                None => (None, None),
            }
        } else {
            (None, None)
        };
        loaders.push(Loader {
            path: f.path.clone(),
            kind,
            size: f.size,
            sha256: f.sha256.clone(),
            arch,
            signed,
            copy_of: None,
        });
    }
    let snapshot = loaders.clone();
    for l in loaders
        .iter_mut()
        .filter(|l| l.kind == LoaderKind::RemovableFallback)
    {
        l.copy_of = snapshot
            .iter()
            .find(|o| o.sha256 == l.sha256 && o.path != l.path)
            .map(|o| o.path.clone());
    }
    let bls_entries = files
        .iter()
        .filter(|f| under(&f.path, "loader/entries") && lower(&f.path).ends_with(".conf"))
        .map(|f| f.path.clone())
        .collect();
    let sbm = sbm_presence(image, offset, len, &files);
    Ok(EspInspection {
        fat_type: report.fat_type.clone(),
        volume_id: report.volume_id.clone(),
        volume_label: report.volume_label.clone(),
        cluster_size: report.cluster_size,
        total_bytes: report.total_bytes,
        free_bytes: report.free_bytes,
        fingerprint: fingerprint(&files, &report.dirs),
        files,
        dirs: report.dirs.clone(),
        loaders,
        bls_entries,
        sbm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_paths() {
        let cases = [
            (
                "EFI/Microsoft/Boot/bootmgfw.efi",
                LoaderKind::WindowsBootManager,
            ),
            ("EFI/Microsoft/Boot/memtest.efi", LoaderKind::WindowsOther),
            ("EFI/BOOT/BOOTX64.EFI", LoaderKind::RemovableFallback),
            ("EFI/Boot/fbx64.efi", LoaderKind::ShimHelper),
            ("EFI/ubuntu/shimx64.efi", LoaderKind::Shim),
            ("EFI/ubuntu/mmx64.efi", LoaderKind::ShimHelper),
            ("EFI/ubuntu/grubx64.efi", LoaderKind::Grub),
            ("EFI/systemd/systemd-bootx64.efi", LoaderKind::SystemdBoot),
            ("EFI/refind/refind_x64.efi", LoaderKind::Refind),
            ("EFI/Linux/fedora-6.10.efi", LoaderKind::LinuxUki),
            ("EFI/sbm/sbm-menu-x86_64.efi", LoaderKind::SbmMenu),
            (
                "EFI/sbm/recovery/slot-a/sbm-core-x86_64.efi",
                LoaderKind::SbmCore,
            ),
            ("EFI/APPLE/EXTENSIONS/Firmware.efi", LoaderKind::Apple),
            ("EFI/tools/shell.efi", LoaderKind::Other),
        ];
        for (path, kind) in cases {
            assert_eq!(classify_loader(path), Some(kind), "{path}");
        }
        assert_eq!(classify_loader("EFI/ubuntu/grub.cfg"), None);
    }

    #[test]
    fn under_is_component_wise() {
        assert!(under("EFI/sbm/x", "EFI/sbm"));
        assert!(under("efi/SBM/x", "EFI/sbm"));
        assert!(!under("EFI/sbmx/x", "EFI/sbm"));
        assert!(!under("EFI/sbm", "EFI/sbm"));
    }

    #[test]
    fn fingerprint_ignores_order_and_case() {
        let a = FileRecord {
            path: "EFI/A.EFI".into(),
            size: 1,
            sha256: "aa".into(),
        };
        let b = FileRecord {
            path: "EFI/b.efi".into(),
            size: 2,
            sha256: "bb".into(),
        };
        let one = fingerprint(&[a.clone(), b.clone()], &["EFI".into()]);
        let two = fingerprint(&[b, a.clone()], &["efi".into()]);
        assert_eq!(one, two);
        let mut changed = a;
        changed.sha256 = "ab".into();
        assert_ne!(one, fingerprint(&[changed], &["EFI".into()]));
    }
}
