//! A self-contained set of media inputs for integration tests.
//!
//! The menus and Core "base" applications are synthetic PE32+ headers made
//! by `fixture::synthetic_efi_app`; nothing here is bootable. All files live
//! under Cargo's per-target scratch directory inside the workspace, never in
//! the system temporary directory.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use sbm_media::assemble::{self, BuildOptions, BuildResult};
use sbm_media::fixture::{self, CoreFixtureSpec};
use sbm_media::io::{read_vec_at, sha256_file, write_at};
use sbm_media::pe::{self, MACHINE_AARCH64, MACHINE_X86_64};
use sbm_media::profile::{DistributionProfile, MediaTarget};
use sbm_types::CpuArch;

pub const EPOCH: i64 = 1_795_651_200;
pub const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
pub const COMMON_REV: &str = "b3c77141504be71bfad6602d8df628f84f704c7b";
pub const MENU_MARK: &str = "SBM-INSTALL-TEST-MENU";

pub fn scratch(name: &str) -> tempfile::TempDir {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sbm-media-it");
    std::fs::create_dir_all(&root).expect("scratch root");
    tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(root)
        .expect("scratch dir")
}

pub fn menu_efi(machine: u16) -> Vec<u8> {
    let sbat = format!(
        "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n{MENU_MARK}-{machine:04x},1,test,menu,0.0.1,https://example.invalid\n"
    );
    pe::append_sections(
        &fixture::synthetic_efi_app(machine),
        &[(".sbat", sbat.as_bytes())],
        "menu",
    )
    .expect("menu")
}

pub fn machine(arch: CpuArch) -> u16 {
    match arch {
        CpuArch::Aarch64 => MACHINE_AARCH64,
        _ => MACHINE_X86_64,
    }
}

pub fn arch_tag(arch: CpuArch) -> &'static str {
    match arch {
        CpuArch::Aarch64 => "aarch64",
        _ => "x86_64",
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub file: String,
    pub fixture: bool,
    pub package_manifest: Option<String>,
    pub package_licenses: Option<String>,
}

/// Inputs plus a lock file whose digests are recomputed by `write_lock`.
pub struct World {
    pub dir: tempfile::TempDir,
    pub entries: BTreeMap<String, Entry>,
}

impl World {
    pub fn new(name: &str) -> World {
        Self::with_arches(name, &[CpuArch::X86_64, CpuArch::Aarch64])
    }

    pub fn new_single_arch(name: &str, arch: CpuArch) -> World {
        Self::with_arches(name, &[arch])
    }

    pub fn with_arches(name: &str, arches: &[CpuArch]) -> World {
        let dir = scratch(name);
        let mut entries = BTreeMap::new();
        for &arch in arches {
            let tag = arch_tag(arch);
            let menu = format!("menu-{tag}.efi");
            std::fs::write(dir.path().join(&menu), menu_efi(machine(arch))).expect("menu");
            entries.insert(
                format!("menu.{tag}"),
                Entry {
                    file: menu,
                    fixture: false,
                    package_manifest: None,
                    package_licenses: None,
                },
            );
            let core = format!("core-{tag}.raw");
            fixture::build_core_fixture(
                &CoreFixtureSpec {
                    arch,
                    base_efi: fixture::synthetic_efi_app(machine(arch)),
                    version: "0.0.1-fixture".into(),
                    source_date_epoch: EPOCH,
                    data_mib: 1,
                },
                &dir.path().join(&core),
            )
            .expect("core fixture");
            entries.insert(
                format!("core.{tag}"),
                Entry {
                    file: core,
                    fixture: true,
                    package_manifest: None,
                    package_licenses: None,
                },
            );
        }
        let world = World { dir, entries };
        world.write_lock();
        world
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn lock_path(&self) -> PathBuf {
        self.path("media.lock.toml")
    }

    pub fn input(&self, key: &str) -> PathBuf {
        self.path(&self.entries[key].file)
    }

    fn sha_or_zero(&self, rel: &str) -> String {
        let path = self.path(rel);
        std::fs::metadata(&path)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| File::open(&path).ok())
            .map(|f| sha256_file(&f).expect("hash"))
            .unwrap_or_else(|| "0".repeat(64))
    }

    /// Rewrite the lock with digests of the files as they are now. Digests
    /// follow symlinks, so a symlinked input carries the right digest and is
    /// rejected only because it is a symlink.
    pub fn write_lock(&self) {
        let mut text = format!(
            "schema = \"sbm-install.media-lock.v1\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = {EPOCH}\nsbm_common_revision = \"{COMMON_REV}\"\n"
        );
        for (key, entry) in &self.entries {
            let sha = self.sha_or_zero(&entry.file);
            text.push_str(&format!(
                "\n[{key}]\npath = \"{}\"\nsha256 = \"{sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = {}\n",
                entry.file,
                "1".repeat(40),
                entry.fixture
            ));
            if let Some(manifest) = &entry.package_manifest {
                let msha = self.sha_or_zero(manifest);
                text.push_str(&format!(
                    "package_manifest = \"{manifest}\"\npackage_manifest_sha256 = \"{msha}\"\n"
                ));
            }
            if let Some(licenses) = &entry.package_licenses {
                let lsha = self.sha_or_zero(licenses);
                text.push_str(&format!(
                    "package_licenses = \"{licenses}\"\npackage_licenses_sha256 = \"{lsha}\"\n"
                ));
            }
        }
        std::fs::write(self.lock_path(), text).expect("lock");
    }

    pub fn options_for(&self, out: &str, target: Option<MediaTarget>) -> BuildOptions {
        BuildOptions {
            lock_path: self.lock_path(),
            out_dir: self.path(out),
            git_commit: COMMIT.into(),
            target,
            profile: DistributionProfile::OfflineFull,
            esp_mib: None,
            zstd_level: 3,
            compress: false,
            lab_one_shot: None,
        }
    }

    pub fn options(&self, out: &str) -> BuildOptions {
        self.options_for(out, Some(MediaTarget::DualArch))
    }

    pub fn build(&self, out: &str) -> sbm_media::Result<BuildResult> {
        assemble::build(&self.options(out))
    }

    pub fn build_for(&self, out: &str, target: MediaTarget) -> sbm_media::Result<BuildResult> {
        assemble::build(&self.options_for(out, Some(target)))
    }
}

pub fn open_rw(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open rw")
}

pub fn flip_byte(path: &Path, offset: u64) {
    let file = open_rw(path);
    let byte = read_vec_at(&file, offset, 1).expect("read")[0];
    write_at(&file, offset, &[byte ^ 0x5a]).expect("write");
}

/// Offset of the first occurrence of `needle` in `path` at or after `from`.
pub fn find(path: &Path, needle: &[u8], from: u64) -> Option<u64> {
    let file = File::open(path).expect("open");
    let len = file.metadata().expect("meta").len();
    let chunk = 4 * 1024 * 1024u64;
    let mut at = from;
    while at < len {
        let n = chunk.min(len - at) as usize + needle.len();
        let n = n.min((len - at) as usize);
        let buf = read_vec_at(&file, at, n).expect("read");
        if let Some(i) = buf.windows(needle.len()).position(|w| w == needle) {
            return Some(at + i as u64);
        }
        at += chunk;
    }
    None
}

pub fn file_sha(path: &Path) -> String {
    sha256_file(&File::open(path).expect("open")).expect("hash")
}

pub fn copy_to(src: &Path, dir: &Path, name: &str) -> PathBuf {
    let dest = dir.join(name);
    std::fs::copy(src, &dest).expect("copy");
    dest
}
