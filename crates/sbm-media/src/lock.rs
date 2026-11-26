//! The media lock: the exact bytes the packer is allowed to consume.
//!
//! Every input is named by path, SHA-256, source repository and revision.
//! Paths are relative to the lock file. A digest mismatch, a missing
//! revision or an unknown key is fatal.

use std::path::{Path, PathBuf};

use sbm_types::{CpuArch, ReleaseChannel};
use serde::{Deserialize, Serialize};

use crate::error::{MediaError, Result};

pub const LOCK_SCHEMA: &str = "sbm-install.media-lock.v1";
pub const ARCHES: [CpuArch; 2] = [CpuArch::X86_64, CpuArch::Aarch64];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedInput {
    pub path: String,
    pub sha256: String,
    /// Owning repository, e.g. `smart-boot-menu/sbm-uefi`.
    pub source: String,
    /// Full commit the bytes were built from.
    pub revision: String,
    pub version: String,
    /// True for clearly labelled stand-ins that are not the real component.
    #[serde(default)]
    pub fixture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerArch {
    pub x86_64: LockedInput,
    pub aarch64: LockedInput,
}

impl PerArch {
    pub fn get(&self, arch: CpuArch) -> &LockedInput {
        match arch {
            CpuArch::Aarch64 => &self.aarch64,
            _ => &self.x86_64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaLock {
    pub schema: String,
    pub release_version: String,
    pub channel: ReleaseChannel,
    pub source_date_epoch: i64,
    /// sbm-common revision whose types this candidate's metadata uses.
    pub sbm_common_revision: String,
    pub menu: PerArch,
    pub core: PerArch,
}

impl MediaLock {
    pub fn is_fixture(&self) -> bool {
        ARCHES
            .iter()
            .any(|a| self.menu.get(*a).fixture || self.core.get(*a).fixture)
    }

    pub fn inputs(&self) -> Vec<(&'static str, CpuArch, &LockedInput)> {
        let mut out = Vec::new();
        for arch in ARCHES {
            out.push(("menu", arch, self.menu.get(arch)));
        }
        for arch in ARCHES {
            out.push(("core", arch, self.core.get(arch)));
        }
        out
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_semver_like(s: &str) -> bool {
    let core = s.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn parse(text: &str, path: &Path) -> Result<MediaLock> {
    let lock_err = |reason: String| MediaError::Lock {
        path: path.to_path_buf(),
        reason,
    };
    let lock: MediaLock = toml::from_str(text).map_err(|e| lock_err(e.to_string()))?;
    if lock.schema != LOCK_SCHEMA {
        return Err(lock_err(format!(
            "schema {:?}, expected {LOCK_SCHEMA}",
            lock.schema
        )));
    }
    if !is_semver_like(&lock.release_version) {
        return Err(lock_err(format!(
            "release_version {:?} is not SemVer",
            lock.release_version
        )));
    }
    if lock.source_date_epoch < 315_532_800 {
        return Err(lock_err(
            "source_date_epoch predates FAT timestamps (1980)".into(),
        ));
    }
    if !is_hex(&lock.sbm_common_revision, 40) {
        return Err(lock_err(
            "sbm_common_revision must be a full lowercase commit".into(),
        ));
    }
    for (role, arch, input) in lock.inputs() {
        let name = format!("{role}.{}", arch_name(arch));
        if !is_hex(&input.sha256, 64) {
            return Err(lock_err(format!(
                "{name}.sha256 must be 64 lowercase hex digits"
            )));
        }
        if !is_hex(&input.revision, 40) {
            return Err(lock_err(format!(
                "{name}.revision must be a full lowercase commit"
            )));
        }
        if input.source.is_empty() || input.version.is_empty() || input.path.is_empty() {
            return Err(lock_err(format!("{name} needs path, source and version")));
        }
        if Path::new(&input.path).is_absolute() {
            return Err(lock_err(format!(
                "{name}.path must be relative to the lock file"
            )));
        }
    }
    Ok(lock)
}

pub fn load(path: &Path) -> Result<(MediaLock, String)> {
    let input = crate::safety::open_regular_input(path)?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut &input.file, &mut text)
        .map_err(|e| MediaError::io(path, e))?;
    let lock = parse(&text, path)?;
    Ok((lock, crate::io::sha256_hex(text.as_bytes())))
}

/// Resolve an input path relative to the lock file's directory.
pub fn resolve(lock_path: &Path, input: &LockedInput) -> PathBuf {
    let base = lock_path.parent().unwrap_or_else(|| Path::new("."));
    base.join(&input.path)
}

pub fn arch_name(arch: CpuArch) -> &'static str {
    match arch {
        CpuArch::X86_64 => "x86_64",
        CpuArch::Aarch64 => "aarch64",
        CpuArch::Ia32 => "ia32",
        CpuArch::Riscv64 => "riscv64",
    }
}

pub fn parse_arch(text: &str) -> Option<CpuArch> {
    match text {
        "x86_64" | "x86-64" | "amd64" | "x64" => Some(CpuArch::X86_64),
        "aarch64" | "arm64" | "aa64" => Some(CpuArch::Aarch64),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample(fixture: bool) -> String {
        let entry = |p: &str| {
            format!(
                "path = \"{p}\"\nsha256 = \"{}\"\nsource = \"smart-boot-menu/x\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = {fixture}\n",
                "a".repeat(64),
                "b".repeat(40)
            )
        };
        format!(
            "schema = \"{LOCK_SCHEMA}\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = 1795651200\nsbm_common_revision = \"{}\"\n[menu.x86_64]\n{}[menu.aarch64]\n{}[core.x86_64]\n{}[core.aarch64]\n{}",
            "c".repeat(40),
            entry("m64.efi"),
            entry("maa.efi"),
            entry("c64.raw"),
            entry("caa.raw")
        )
    }

    #[test]
    fn parses_and_flags_fixtures() {
        let lock = parse(&sample(true), Path::new("x.toml")).expect("parse");
        assert!(lock.is_fixture());
        assert_eq!(lock.channel, ReleaseChannel::Beta);
        let real = parse(&sample(false), Path::new("x.toml")).expect("parse");
        assert!(!real.is_fixture());
    }

    #[test]
    fn rejects_short_digests_and_unknown_keys() {
        let bad = sample(false).replacen(&"a".repeat(64), "abc", 1);
        assert!(parse(&bad, Path::new("x.toml")).is_err());
        let extra = format!("{}\nsurprise = 1\n", sample(false));
        assert!(parse(&extra, Path::new("x.toml")).is_err());
        let upper = sample(false).replacen(&"b".repeat(40), &"B".repeat(40), 1);
        assert!(parse(&upper, Path::new("x.toml")).is_err());
    }
}
