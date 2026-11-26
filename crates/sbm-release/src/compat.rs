//! Release compatibility checks (Spec 07: ReleaseManifest, ProtocolVersion,
//! channel policy, architecture coverage, SBAT floor, and key-scope gating).

use serde::{Deserialize, Serialize};

use sbm_protocol::PROTOCOL_V1;
use sbm_types::{
    CpuArch, RELEASE_MANIFEST_SCHEMA_VERSION_V1_1, ReleaseChannel, ReleaseManifest,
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
    pub matched_media: Vec<String>,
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
            checks.push("key scope: DEVELOPMENT (explicitly opted in)".into());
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
    let matched_artifacts: Vec<&sbm_types::ReleaseArtifact> = manifest
        .artifacts
        .iter()
        .filter(|a| a.arch == req.arch)
        .collect();

    if matched_media.is_empty() && matched_artifacts.is_empty() {
        errors.push(format!(
            "release lists no media or artifacts for {:?}",
            req.arch
        ));
    } else {
        checks.push(format!(
            "architecture {:?} covered ({} media, {} artifacts)",
            req.arch,
            matched_media.len(),
            matched_artifacts.len()
        ));
    }

    if let Some(floor) = req.min_sbat_generation {
        for art in &matched_artifacts {
            if let Some(sbat_gen) = art.sbat_generation
                && sbat_gen < floor
            {
                errors.push(format!(
                    "artifact {} has SBAT generation {sbat_gen} < required minimum {floor}",
                    art.filename
                ));
            }
        }
    }

    CompatReport {
        compatible: errors.is_empty(),
        release_version: manifest.release_version.clone(),
        channel: manifest.channel,
        key_scope,
        matched_media,
        checks,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_types::ReleaseMedia;

    fn sample_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: RELEASE_MANIFEST_SCHEMA_VERSION_V1_1.into(),
            release_version: "0.0.1".into(),
            channel: ReleaseChannel::Beta,
            published_at_unix: 1_795_651_200,
            git_commit: "0".repeat(40),
            minimum_protocol_major: 1,
            minimum_protocol_minor: 0,
            artifacts: Vec::new(),
            media: vec![ReleaseMedia {
                filename: "sbm-0.0.1-uefi-dualarch.raw".into(),
                size_bytes: 1024,
                sha256: "a".repeat(64),
                architectures: vec![CpuArch::X86_64, CpuArch::Aarch64],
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
        assert!(check_manifest_compat(&m, KeyScope::Development, &dev_req).compatible);
    }

    #[test]
    fn protocol_and_channel_mismatches_fail_closed() {
        let mut m = sample_manifest();
        m.minimum_protocol_major = 2;
        let mut req = CompatRequest::for_arch(CpuArch::X86_64);
        req.allow_development_keys = true;
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);

        m.minimum_protocol_major = 1;
        m.channel = ReleaseChannel::Nightly;
        assert!(!check_manifest_compat(&m, KeyScope::Development, &req).compatible);
    }
}
