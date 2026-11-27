//! Install-owned metadata documents: the on-ESP media description and the
//! build receipt, plus strict validation for shared `sbm-common`
//! [`ReleaseManifest`] documents. Shared contracts (`RecoveryManifest`,
//! `BootPolicy`, `ReleaseManifest`) come from `sbm-common` and are not
//! redefined here.

use std::collections::BTreeSet;

use sbm_types::{
    ComponentKind, CpuArch, RELEASE_MANIFEST_SCHEMA_VERSION_V1_1, ReleaseManifest,
    SCHEMA_VERSION_V1,
};
use serde::{Deserialize, Serialize};

use crate::error::{MediaError, Result};
use crate::lock::{arch_name, is_hex, is_semver_like};
use crate::pe::SbatEntry;

pub const MEDIA_SCHEMA: &str = "sbm-install.media.v1";
pub const RECEIPT_SCHEMA: &str = "sbm-install.build-receipt.v1";
pub const RELEASE_MANIFEST_FILENAME: &str = "release-manifest.v1.json";
pub const RELEASE_MANIFEST_LAB_FILENAME: &str = "release-manifest-lab.v1.json";

pub const FIXTURE_WARNING: &str =
    "FIXTURE MEDIA: the recovery slots hold labelled test stand-ins, not SBM Core";
pub const EXPERIMENTAL_DUALARCH_WARNING: &str = "EXPERIMENTAL DUAL-ARCHITECTURE MEDIA: optional non-gating image per ADR-009; architecture-specific media is recommended";
pub const TRUST_DISCLAIMER: &str = "Unsigned local assembly or development-key TUF signing is NOT production trust. PE Authenticode presence alone never proves production Secure Boot support.";

/// Paths on the ESP, relative to the volume root.
pub mod paths {
    pub const BOOT_X64: &str = "EFI/BOOT/BOOTX64.EFI";
    pub const BOOT_AA64: &str = "EFI/BOOT/BOOTAA64.EFI";
    pub const RECOVERY_MANIFEST: &str = "EFI/sbm/recovery/manifest.json";
    pub const POLICY: &str = "EFI/sbm/policy.json";
    pub const MEDIA: &str = "EFI/sbm/media.json";
    pub const STATE_DIR: &str = "EFI/sbm/state";
    pub const HANDOFF_DIR: &str = "EFI/sbm/handoff";
}

/// Optional verified package provenance derived from companion mkosi manifests
/// and license TSVs pinned in the media lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenses_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenses_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_entry_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentRecord {
    pub role: String,
    pub arch: String,
    pub source: String,
    pub revision: String,
    pub version: String,
    pub sha256: String,
    pub fixture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roothash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbat_generation: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sbat_entries: Vec<SbatEntry>,
    #[serde(default)]
    pub authenticode_present: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secure_boot_trust: String,
    #[serde(default)]
    pub production_secure_boot_claimed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_bundle_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_provenance: Option<PackageProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionRecord {
    pub number: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub type_guid: String,
    pub partuuid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

fn default_profile() -> String {
    "offline-full".into()
}

/// `\EFI\sbm\media.json`: what this medium is and what it contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDescription {
    pub schema: String,
    pub release_version: String,
    pub channel: String,
    pub candidate: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub experimental: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub source_date_epoch: i64,
    pub sbm_common_revision: String,
    pub components: Vec<ComponentRecord>,
    pub partitions: Vec<PartitionRecord>,
    pub files: Vec<FileRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputRecord {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRecord {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rustc_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub build_target: String,
    pub zstd_library: String,
    pub zstd_level: i32,
    #[serde(default)]
    pub compressed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspRecord {
    pub fat_type: String,
    pub volume_id: String,
    pub volume_label: String,
    pub bytes: u64,
    pub free_bytes: u64,
    pub files: Vec<FileRecord>,
}

/// Explicit boundary between unsigned local builds / dev keys and production trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBoundaryRecord {
    pub release_signing_status: String,
    pub production_tuf_signed: bool,
    pub secure_boot_production_claimed: bool,
    pub note: String,
}

/// Exact commands to reproduce and verify this build without host-specific paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildCommands {
    pub build: String,
    pub verify: String,
}

/// `build-receipt.json`: everything needed to reproduce and audit the
/// candidate. Contains no host names, user names or wall-clock times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReceipt {
    pub schema: String,
    pub release_version: String,
    pub channel: String,
    pub candidate: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub experimental: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub source_date_epoch: i64,
    pub git_commit: String,
    pub sbm_common_revision: String,
    pub lock_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_manifest_filename: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_manifest_sha256: String,
    pub tool: ToolRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_boundary: Option<TrustBoundaryRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands: Option<BuildCommands>,
    pub components: Vec<ComponentRecord>,
    pub disk_guid: String,
    pub sector_size: u64,
    pub partitions: Vec<PartitionRecord>,
    pub esp: EspRecord,
    pub verified: Vec<String>,
    pub outputs: Vec<OutputRecord>,
}

/// Validate that a [`ReleaseManifest`] is structurally complete, well-formed,
/// and obeys Spec 07 §17 provenance & artifact completeness rules.
pub fn validate_release_manifest(manifest: &ReleaseManifest) -> Result<()> {
    let bad = |reason: String| MediaError::input("release-manifest", reason);
    if manifest.schema_version != SCHEMA_VERSION_V1
        && manifest.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION_V1_1
    {
        return Err(bad(format!(
            "unsupported schema_version {:?}, expected {SCHEMA_VERSION_V1} or {RELEASE_MANIFEST_SCHEMA_VERSION_V1_1}",
            manifest.schema_version
        )));
    }
    if !manifest.media.is_empty() && manifest.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION_V1_1
    {
        return Err(bad(
            "manifests publishing media entries must use schema_version \"1.1\"".into(),
        ));
    }
    if !is_semver_like(&manifest.release_version) {
        return Err(bad(format!(
            "release_version {:?} is not SemVer",
            manifest.release_version
        )));
    }
    if !is_hex(&manifest.git_commit, 40) {
        return Err(bad(
            "git_commit must be a full 40-character lowercase hex commit".into(),
        ));
    }
    if manifest.minimum_protocol_major == 0 {
        return Err(bad("minimum_protocol_major must be >= 1".into()));
    }
    if manifest.artifacts.is_empty() && manifest.media.is_empty() {
        return Err(bad("manifest lists neither artifacts nor media".into()));
    }

    let mut seen_artifacts = BTreeSet::new();
    for art in &manifest.artifacts {
        if art.filename.is_empty() {
            return Err(bad("artifact has an empty filename".into()));
        }
        if art.size_bytes == 0 {
            return Err(bad(format!(
                "artifact {} has zero size_bytes",
                art.filename
            )));
        }
        if !is_hex(&art.sha256, 64) {
            return Err(bad(format!(
                "artifact {} sha256 must be 64 lowercase hex digits",
                art.filename
            )));
        }
        if !seen_artifacts.insert((
            format!("{:?}", art.component),
            arch_name(art.arch),
            art.filename.as_str(),
        )) {
            return Err(bad(format!(
                "duplicate artifact entry for {} ({})",
                art.filename,
                arch_name(art.arch)
            )));
        }
    }

    let mut seen_media = BTreeSet::new();
    let mut media_arches: BTreeSet<&'static str> = BTreeSet::new();
    for m in &manifest.media {
        if m.filename.is_empty() {
            return Err(bad("media entry has an empty filename".into()));
        }
        if m.size_bytes == 0 {
            return Err(bad(format!("media {} has zero size_bytes", m.filename)));
        }
        if !is_hex(&m.sha256, 64) {
            return Err(bad(format!(
                "media {} sha256 must be 64 lowercase hex digits",
                m.filename
            )));
        }
        if m.architectures.is_empty() {
            return Err(bad(format!("media {} lists no architectures", m.filename)));
        }
        if !seen_media.insert(m.filename.as_str()) {
            return Err(bad(format!("duplicate media entry for {}", m.filename)));
        }
        let mut entry_arches = BTreeSet::new();
        for &arch in &m.architectures {
            let name = arch_name(arch);
            if !entry_arches.insert(name) {
                return Err(bad(format!(
                    "media {} repeats architecture {name}",
                    m.filename
                )));
            }
            media_arches.insert(name);
        }
    }

    // Spec 07 §17: every manifest publishing bootable media MUST populate
    // `artifacts` with the native firmware binary (`SbmUefi`) and recovery UKI
    // (`SbmCoreUki`) for every architecture covered by `media`.
    if !media_arches.is_empty() {
        for arch_str in media_arches {
            let arch = match arch_str {
                "x86_64" => CpuArch::X86_64,
                "aarch64" => CpuArch::Aarch64,
                _ => continue,
            };
            let has_uefi = manifest
                .artifacts
                .iter()
                .any(|a| a.component == ComponentKind::SbmUefi && a.arch == arch);
            let has_uki = manifest
                .artifacts
                .iter()
                .any(|a| a.component == ComponentKind::SbmCoreUki && a.arch == arch);
            if !has_uefi {
                return Err(bad(format!(
                    "manifest covers {arch_str} media but is missing an sbm-uefi artifact record"
                )));
            }
            if !has_uki {
                return Err(bad(format!(
                    "manifest covers {arch_str} media but is missing an sbm-core-uki artifact record"
                )));
            }
        }
    }

    Ok(())
}

/// `sha256sum`-compatible sidecar text.
pub fn sidecar(sha256: &str, filename: &str) -> String {
    format!("{sha256}  {filename}\n")
}

pub fn parse_sidecar(text: &str) -> Option<(String, String)> {
    let line = text.lines().next()?;
    let (hash, name) = line.split_once("  ")?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((
        hash.to_ascii_lowercase(),
        name.trim_start_matches('*').to_string(),
    ))
}

pub fn to_json(value: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut out = serde_json::to_vec_pretty(value)?;
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_types::{FirmwarePlatform, ReleaseArtifact, ReleaseChannel, ReleaseMedia};

    fn valid_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: RELEASE_MANIFEST_SCHEMA_VERSION_V1_1.into(),
            release_version: "0.0.1".into(),
            channel: ReleaseChannel::Beta,
            published_at_unix: 1_795_651_200,
            git_commit: "a".repeat(40),
            minimum_protocol_major: 1,
            minimum_protocol_minor: 0,
            artifacts: vec![
                ReleaseArtifact {
                    component: ComponentKind::SbmUefi,
                    arch: CpuArch::X86_64,
                    platform: FirmwarePlatform::UefiNative,
                    filename: "sbm-uefi-x86_64.efi".into(),
                    size_bytes: 230_912,
                    sha256: "b".repeat(64),
                    sbat_generation: Some(1),
                    signature_bundle_url: None,
                },
                ReleaseArtifact {
                    component: ComponentKind::SbmCoreUki,
                    arch: CpuArch::X86_64,
                    platform: FirmwarePlatform::UefiNative,
                    filename: "sbm-core-x86_64.efi".into(),
                    size_bytes: 80_909_144,
                    sha256: "c".repeat(64),
                    sbat_generation: Some(1),
                    signature_bundle_url: None,
                },
            ],
            media: vec![ReleaseMedia {
                filename: "sbm-0.0.1-uefi-x86_64.raw".into(),
                size_bytes: 1_120_927_744,
                sha256: "d".repeat(64),
                architectures: vec![CpuArch::X86_64],
            }],
        }
    }

    #[test]
    fn sidecar_round_trips() {
        let text = sidecar(&"ab".repeat(32), "x.raw");
        assert_eq!(
            parse_sidecar(&text),
            Some(("ab".repeat(32), "x.raw".into()))
        );
        assert_eq!(parse_sidecar("nothex  x"), None);
    }

    #[test]
    fn release_manifest_validator_rejects_incomplete_or_malformed_manifests() {
        let m = valid_manifest();
        validate_release_manifest(&m).expect("valid");

        // Empty artifacts when media is present must fail.
        let mut empty_arts = m.clone();
        empty_arts.artifacts.clear();
        assert!(validate_release_manifest(&empty_arts).is_err());

        // Uppercase or short sha256 must fail.
        let mut bad_sha = m.clone();
        bad_sha.media[0].sha256 = "D".repeat(64);
        assert!(validate_release_manifest(&bad_sha).is_err());

        // Non-40-char git_commit must fail.
        let mut bad_commit = m.clone();
        bad_commit.git_commit = "abc123".into();
        assert!(validate_release_manifest(&bad_commit).is_err());

        // Missing UKI artifact for a covered arch must fail.
        let mut no_uki = m;
        no_uki.artifacts.pop();
        assert!(validate_release_manifest(&no_uki).is_err());
    }
}
