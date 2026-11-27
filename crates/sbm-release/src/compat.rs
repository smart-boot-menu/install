//! Release compatibility checks (Spec 07: ReleaseManifest, ProtocolVersion,
//! channel policy, architecture coverage, artifact completeness, SBAT floor,
//! and key-scope gating).

use serde::{Deserialize, Serialize};

use sbm_media::metadata::validate_release_manifest;
use sbm_protocol::PROTOCOL_V1;
use sbm_types::{
    ComponentKind, CpuArch, RELEASE_MANIFEST_SCHEMA_VERSION_V1_1, ReleaseChannel, ReleaseManifest,
    SCHEMA_VERSION_V1,
};

use crate::tuf::KeyScope;

#[derive(Debug, Clone)]
pub struct CompatRequest {
    pub arch: CpuArch,
    pub supported_protocol_major: u16,
    pub supported_protocol_minor: u16,
    pub allowed_channels: Vec<ReleaseChannel>,
    pub min_sbat_generation: Option<u32>,
    /// Must be explicitly enabled to accept development-signed releases.
    pub allow_development_keys: bool,
}

impl CompatRequest {
    pub fn for_arch(arch: CpuArch) -> Self {
        CompatRequest {
            arch,
            supported_protocol_major: PROTOCOL_V1.major,
            supported_protocol_minor: PROTOCOL_V1.minor,
            allowed_channels: vec![ReleaseChannel::Stable, ReleaseChannel::Beta],
            min_sbat_generation: None,
            allow_development_keys: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatReport {
    pub compatible: bool,
    pub release_version: String,
    pub channel: ReleaseChannel,
    pub key_scope: KeyScope,
    /// Always `false` from manifest inspection alone: Secure Boot trust
    /// requires verified firmware certificate chaining, not mere signature presence.
    pub secure_boot_production_claimed: bool,
    pub matched_media: Vec<String>,
    pub matched_artifacts: Vec<String>,
    pub checks: Vec<String>,
    pub errors: Vec<String>,
}

/// Evaluate a [`ReleaseManifest`] against Spec 07 compatibility rules.
pub fn check_manifest_compat(
    manifest: &ReleaseManifest,
    key_scope: KeyScope,
    req: &CompatRequest,
) -> CompatReport {
    let mut checks = Vec::new();
    let mut errors = Vec::new();

    if manifest.schema_version == SCHEMA_VERSION_V1
        || manifest.schema_version == RELEASE_MANIFEST_SCHEMA_VERSION_V1_1
    {
        checks.push(format!("schema version {}", manifest.schema_version));
    } else {
        errors.push(format!(
            "unsupported ReleaseManifest schema_version {:?}",
            manifest.schema_version
        ));
    }

    match validate_release_manifest(manifest) {
        Ok(()) => checks.push(format!(
            "manifest structural completeness verified (git_commit {}, {} artifact(s), {} media)",
            &manifest.git_commit[..12.min(manifest.git_commit.len())],
            manifest.artifacts.len(),
            manifest.media.len()
        )),
        Err(e) => errors.push(format!("malformed or incomplete manifest: {e}")),
    }

    // Spec 07 section 18: major must match; minimum minor must not exceed what we speak.
    if manifest.minimum_protocol_major != req.supported_protocol_major {
        errors.push(format!(
            "incompatible protocol major: release requires {}.{}, installer supports {}.{}",
            manifest.minimum_protocol_major,
            manifest.minimum_protocol_minor,
            req.supported_protocol_major,
            req.supported_protocol_minor
        ));
    } else if manifest.minimum_protocol_minor > req.supported_protocol_minor {
        errors.push(format!(
            "release requires newer protocol {}.{} than installer's {}.{}",
            manifest.minimum_protocol_major,
            manifest.minimum_protocol_minor,
            req.supported_protocol_major,
            req.supported_protocol_minor
        ));
    } else {
        checks.push(format!(
            "protocol {}.{} compatible with installer {}.{}",
            manifest.minimum_protocol_major,
            manifest.minimum_protocol_minor,
            req.supported_protocol_major,
            req.supported_protocol_minor
        ));
    }

    if !req.allowed_channels.is_empty() && !req.allowed_channels.contains(&manifest.channel) {
        errors.push(format!(
            "release channel {:?} is not in allowed channels {:?}",
            manifest.channel, req.allowed_channels
        ));
    } else {
        checks.push(format!("channel {:?} allowed", manifest.channel));
    }

    match key_scope {
        KeyScope::Development if !req.allow_development_keys => {
            errors.push(
                "signed with DEVELOPMENT keys only; pass allow_development_keys for lab/testing"
                    .into(),
            );
        }
        KeyScope::Development => {
            checks
                .push("key scope: DEVELOPMENT (explicitly opted in; NOT production trust)".into());
        }
        KeyScope::Production => {
            checks.push("key scope: production".into());
        }
    }

    let matched_media: Vec<String> = manifest
        .media
        .iter()
        .filter(|m| m.architectures.contains(&req.arch))
        .map(|m| m.filename.clone())
        .collect();
    let matched_artifacts_refs: Vec<&sbm_types::ReleaseArtifact> = manifest
        .artifacts
        .iter()
        .filter(|a| a.arch == req.arch)
        .collect();
    let matched_artifacts: Vec<String> = matched_artifacts_refs
        .iter()
        .map(|a| a.filename.clone())
        .collect();

    if matched_media.is_empty() && matched_artifacts_refs.is_empty() {
        errors.push(format!(
            "release lists no media or artifacts for {:?}",
            req.arch
        ));
    } else {
        checks.push(format!(
            "architecture {:?} covered ({} media, {} artifacts)",
            req.arch,
            matched_media.len(),
            matched_artifacts_refs.len()
        ));
    }

    if let Some(floor) = req.min_sbat_generation {
        let efi_artifacts: Vec<&&sbm_types::ReleaseArtifact> = matched_artifacts_refs
            .iter()
            .filter(|a| {
                matches!(
                    a.component,
                    ComponentKind::SbmUefi | ComponentKind::SbmCoreUki
                )
            })
            .collect();
        if efi_artifacts.is_empty() {
            errors.push(format!(
                "min_sbat_generation {floor} requested, but no EFI artifacts were listed for {:?}",
                req.arch
            ));
        } else {
            for art in efi_artifacts {
                match art.sbat_generation {
                    Some(sbat_gen) if sbat_gen >= floor => {
                        checks.push(format!(
                            "sbat: {} generation {sbat_gen} >= {floor}",
                            art.filename
                        ));
                    }
                    Some(sbat_gen) => {
                        errors.push(format!(
                            "artifact {} has SBAT generation {sbat_gen} < required minimum {floor}",
                            art.filename
                        ));
                    }
                    None => {
                        errors.push(format!(
                            "artifact {} has no sbat_generation; required minimum is {floor}",
                            art.filename
                        ));
                    }
                }
            }
        }
    }

    CompatReport {
        compatible: errors.is_empty(),
        release_version: manifest.release_version.clone(),
        channel: manifest.channel,
        key_scope,
        secure_boot_production_claimed: false,
        matched_media,
        matched_artifacts,
        checks,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_types::{FirmwarePlatform, ReleaseArtifact, ReleaseMedia};

    fn sample_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: RELEASE_MANIFEST_SCHEMA_VERSION_V1_1.into(),
            release_version: "0.0.1".into(),
            channel: ReleaseChannel::Beta,
            published_at_unix: 1_795_651_200,
            git_commit: "0".repeat(40),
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
                    size_bytes: 80_000_000,
                    sha256: "c".repeat(64),
                    sbat_generation: Some(1),
                    signature_bundle_url: None,
                },
            ],
            media: vec![ReleaseMedia {
                filename: "sbm-0.0.1-uefi-x86_64.raw".into(),
                size_bytes: 1024,
                sha256: "a".repeat(64),
                architectures: vec![CpuArch::X86_64],
            }],
        }
    }

    #[test]
    fn dev_keys_rejected_unless_opted_in() {
        let m = sample_manifest();
        let req = CompatRequest::for_arch(CpuArch::X86_64);
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);
        let mut dev_req = req;
        dev_req.allow_development_keys = true;
        let report = check_manifest_compat(&m, KeyScope::Development, &dev_req);
        assert!(report.compatible, "errors: {:?}", report.errors);
        assert!(!report.secure_boot_production_claimed);
        assert_eq!(report.matched_artifacts.len(), 2);
    }

    #[test]
    fn protocol_channel_arch_and_sbat_mismatches_fail_closed() {
        let mut m = sample_manifest();
        let mut req = CompatRequest::for_arch(CpuArch::X86_64);
        req.allow_development_keys = true;

        // Wrong architecture (manifest is x86_64-only).
        let mut arm_req = CompatRequest::for_arch(CpuArch::Aarch64);
        arm_req.allow_development_keys = true;
        assert!(!check_manifest_compat(&m, KeyScope::Development, &arm_req).compatible);

        // SBAT floor enforcement (generation 1 fails against floor 2; None fails against floor 1).
        req.min_sbat_generation = Some(2);
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);
        req.min_sbat_generation = Some(1);
        assert!(check_manifest_compat(&m, KeyScope::Development, &req).compatible);
        m.artifacts[1].sbat_generation = None;
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);
        m.artifacts[1].sbat_generation = Some(1);

        // Protocol & channel mismatch.
        m.minimum_protocol_major = 2;
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);
        m.minimum_protocol_major = 1;
        m.channel = ReleaseChannel::Nightly;
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);

        // Empty artifacts with media present fails completeness check.
        m.channel = ReleaseChannel::Beta;
        m.artifacts.clear();
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);
    }
}
