//! The media lock: the exact bytes the packer is allowed to consume.
//!
//! Every input is named by path, SHA-256, source repository and revision.
//! Paths are relative to the lock file. A digest mismatch, a missing
//! revision or an unknown key is fatal.
//!
//! A lock file may declare either a single architecture (`x86_64` or
//! `aarch64`) or both architectures. The single architecture-aware assembler
//! selects the requested [`MediaTarget`] (`x86_64`, `aarch64`, or optional
//! experimental `dualarch`) and refuses any build whose target architecture
//! is absent from the lock.

use std::path::{Path, PathBuf};

use sbm_types::{CpuArch, ReleaseChannel};
use serde::{Deserialize, Serialize};

use crate::error::{MediaError, Result};
use crate::profile::{DistributionProfile, MediaTarget};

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
    /// Optional relative path to a companion mkosi JSON package manifest
    /// (e.g. `sbm-core-arm64.manifest`), pinned by `package_manifest_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manifest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manifest_sha256: Option<String>,
    /// Optional relative path to a companion package license TSV, pinned by
    /// `package_licenses_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_licenses: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_licenses_sha256: Option<String>,
    /// Optional URL to an external Sigstore/Cosign signature bundle for
    /// `ReleaseArtifact.signature_bundle_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_bundle_url: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerArch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x86_64: Option<LockedInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aarch64: Option<LockedInput>,
}

impl PerArch {
    pub fn get(&self, arch: CpuArch) -> Option<&LockedInput> {
        match arch {
            CpuArch::X86_64 => self.x86_64.as_ref(),
            CpuArch::Aarch64 => self.aarch64.as_ref(),
            _ => None,
        }
    }

    pub fn arches(&self) -> Vec<CpuArch> {
        let mut out = Vec::new();
        if self.x86_64.is_some() {
            out.push(CpuArch::X86_64);
        }
        if self.aarch64.is_some() {
            out.push(CpuArch::Aarch64);
        }
        out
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
    /// Optional distribution profile preset (defaults to `offline-full`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<DistributionProfile>,
    /// Optional default target when `--arch` is not specified on the CLI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target: Option<MediaTarget>,
    /// Optional minimum ESP size override in MiB (cannot go below Spec 03 floor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_mib: Option<u64>,
    pub menu: PerArch,
    pub core: PerArch,
}

impl MediaLock {
    pub fn available_arches(&self) -> Vec<CpuArch> {
        self.menu.arches()
    }

    pub fn supports_target(&self, target: MediaTarget) -> bool {
        target
            .arches()
            .iter()
            .all(|a| self.menu.get(*a).is_some() && self.core.get(*a).is_some())
    }

    /// Resolve the default target when a caller does not pass an explicit `--arch`:
    /// 1. `lock.default_target`, if declared;
    /// 2. The single architecture present in a single-arch lockfile;
    /// 3. The host's native architecture (per ADR-009 & Agent 16 DX policy).
    pub fn resolve_default_target(&self) -> Result<MediaTarget> {
        if let Some(target) = self.default_target {
            return Ok(target);
        }
        let avail = self.available_arches();
        if avail.len() == 1
            && let Some(single) = MediaTarget::from_arches(&avail)
        {
            return Ok(single);
        }
        if let Some(native) = MediaTarget::native()
            && self.supports_target(native)
        {
            return Ok(native);
        }
        Err(MediaError::input(
            "arch",
            "cannot infer a single native architecture from this lockfile; pass --arch x86_64|aarch64|dualarch",
        ))
    }

    pub fn is_fixture(&self) -> bool {
        self.inputs().iter().any(|(_, _, i)| i.fixture)
    }

    pub fn is_fixture_for(&self, target: MediaTarget) -> bool {
        target.arches().iter().any(|a| {
            self.menu.get(*a).is_some_and(|i| i.fixture)
                || self.core.get(*a).is_some_and(|i| i.fixture)
        })
    }

    pub fn inputs(&self) -> Vec<(&'static str, CpuArch, &LockedInput)> {
        let mut out = Vec::new();
        for arch in ARCHES {
            if let Some(i) = self.menu.get(arch) {
                out.push(("menu", arch, i));
            }
        }
        for arch in ARCHES {
            if let Some(i) = self.core.get(arch) {
                out.push(("core", arch, i));
            }
        }
        out
    }

    pub fn inputs_for(
        &self,
        target: MediaTarget,
    ) -> Result<Vec<(&'static str, CpuArch, &LockedInput)>> {
        let mut out = Vec::new();
        for &arch in target.arches() {
            let menu = self.menu.get(arch).ok_or_else(|| {
                MediaError::input(
                    "lock",
                    format!(
                        "requested target {} requires [menu.{}], which is absent from the lockfile",
                        target.slug(),
                        arch_name(arch)
                    ),
                )
            })?;
            out.push(("menu", arch, menu));
        }
        for &arch in target.arches() {
            let core = self.core.get(arch).ok_or_else(|| {
                MediaError::input(
                    "lock",
                    format!(
                        "requested target {} requires [core.{}], which is absent from the lockfile",
                        target.slug(),
                        arch_name(arch)
                    ),
                )
            })?;
            out.push(("core", arch, core));
        }
        Ok(out)
    }
}

pub(crate) fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(crate) fn is_semver_like(s: &str) -> bool {
    // Accepts both `g-ai/versioning` (`YY.MM.DD#N`, `YY.MM.DD-LTS`) and SemVer (`X.Y.Z`).
    let core = s.split(['#', '-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some((_, ordinal)) = s.split_once('#') {
        return !ordinal.is_empty() && ordinal.bytes().all(|b| b.is_ascii_digit());
    }
    true
}

fn validate_optional_pinned_file(
    name: &str,
    field: &str,
    path: Option<&String>,
    sha: Option<&String>,
) -> std::result::Result<(), String> {
    match (path, sha) {
        (None, None) => Ok(()),
        (Some(_), None) => Err(format!(
            "{name}.{field} requires {name}.{field}_sha256 to pin its exact digest"
        )),
        (None, Some(_)) => Err(format!(
            "{name}.{field}_sha256 is set without {name}.{field}"
        )),
        (Some(p), Some(h)) => {
            if p.is_empty() || Path::new(p).is_absolute() {
                return Err(format!("{name}.{field} must be a non-empty relative path"));
            }
            if !is_hex(h, 64) {
                return Err(format!(
                    "{name}.{field}_sha256 must be 64 lowercase hex digits"
                ));
            }
            Ok(())
        }
    }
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
    let menu_arches = lock.menu.arches();
    let core_arches = lock.core.arches();
    if menu_arches.is_empty() {
        return Err(lock_err(
            "lockfile must declare at least one architecture under [menu.<arch>] and [core.<arch>]"
                .into(),
        ));
    }
    if menu_arches != core_arches {
        return Err(lock_err(format!(
            "menu architectures ({:?}) and core architectures ({:?}) must match",
            menu_arches, core_arches
        )));
    }
    if let Some(target) = lock.default_target
        && !lock.supports_target(target)
    {
        return Err(lock_err(format!(
            "default_target {:?} requires architectures not present in this lockfile",
            target.slug()
        )));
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
        validate_optional_pinned_file(
            &name,
            "package_manifest",
            input.package_manifest.as_ref(),
            input.package_manifest_sha256.as_ref(),
        )
        .map_err(&lock_err)?;
        validate_optional_pinned_file(
            &name,
            "package_licenses",
            input.package_licenses.as_ref(),
            input.package_licenses_sha256.as_ref(),
        )
        .map_err(&lock_err)?;
        if let Some(url) = &input.signature_bundle_url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return Err(lock_err(format!(
                "{name}.signature_bundle_url must be an http(s) URL"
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

/// Resolve a relative path against the lock file's directory.
pub fn resolve_relative(lock_path: &Path, rel: &str) -> PathBuf {
    let base = lock_path.parent().unwrap_or_else(|| Path::new("."));
    base.join(rel)
}

/// Resolve an input path relative to the lock file's directory.
pub fn resolve(lock_path: &Path, input: &LockedInput) -> PathBuf {
    resolve_relative(lock_path, &input.path)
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

    pub fn sample_single_arch(arch: &str, fixture: bool) -> String {
        let entry = |p: &str| {
            format!(
                "path = \"{p}\"\nsha256 = \"{}\"\nsource = \"smart-boot-menu/x\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = {fixture}\n",
                "a".repeat(64),
                "b".repeat(40)
            )
        };
        format!(
            "schema = \"{LOCK_SCHEMA}\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = 1795651200\nsbm_common_revision = \"{}\"\n[menu.{arch}]\n{}[core.{arch}]\n{}",
            "c".repeat(40),
            entry("menu.efi"),
            entry("core.raw"),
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
    fn parses_single_arch_lock_and_rejects_mismatched_target() {
        let lock =
            parse(&sample_single_arch("aarch64", false), Path::new("a.toml")).expect("single arch");
        assert_eq!(lock.available_arches(), vec![CpuArch::Aarch64]);
        assert!(lock.supports_target(MediaTarget::Aarch64));
        assert!(!lock.supports_target(MediaTarget::X86_64));
        assert!(!lock.supports_target(MediaTarget::DualArch));
        assert_eq!(
            lock.resolve_default_target().expect("default"),
            MediaTarget::Aarch64
        );
        assert!(lock.inputs_for(MediaTarget::X86_64).is_err());
        assert!(lock.inputs_for(MediaTarget::DualArch).is_err());
    }

    #[test]
    fn rejects_unmatched_menu_and_core_arches() {
        let bad = format!(
            "schema = \"{LOCK_SCHEMA}\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = 1795651200\nsbm_common_revision = \"{}\"\n[menu.x86_64]\npath = \"m.efi\"\nsha256 = \"{}\"\nsource = \"s\"\nrevision = \"{}\"\nversion = \"0.0.1\"\n[core.aarch64]\npath = \"c.raw\"\nsha256 = \"{}\"\nsource = \"s\"\nrevision = \"{}\"\nversion = \"0.0.1\"\n",
            "c".repeat(40),
            "a".repeat(64),
            "b".repeat(40),
            "a".repeat(64),
            "b".repeat(40),
        );
        assert!(parse(&bad, Path::new("bad.toml")).is_err());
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

    #[test]
    fn requires_pinned_digest_for_package_provenance() {
        let unpinned = format!(
            "{}package_manifest = \"core.manifest\"\n",
            sample_single_arch("x86_64", false)
        );
        assert!(parse(&unpinned, Path::new("x.toml")).is_err());

        let pinned = format!(
            "{}package_manifest = \"core.manifest\"\npackage_manifest_sha256 = \"{}\"\n",
            sample_single_arch("x86_64", false),
            "d".repeat(64)
        );
        assert!(parse(&pinned, Path::new("x.toml")).is_ok());
    }
}
