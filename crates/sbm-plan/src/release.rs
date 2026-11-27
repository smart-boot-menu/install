//! Verify an SBM boot medium before anything is planned from it.
//!
//! The medium is checked end to end by [`sbm_media::verify::verify_image`]
//! (GPT, ESP, recovery manifest, policy, PE machines, PARTUUIDs derived from
//! the roothash, dm-verity trees recomputed). On top of that this module
//! hashes the whole file, cross-checks an optional `sha256sum` sidecar and an
//! optional `release-manifest.v1.json` (validating schema, media entry,
//! architectures, and every included `SbmUefi` / `SbmCoreUki` artifact
//! record), checks protocol compatibility, and extracts the per-architecture
//! payload the install plan copies.
//!
//! The ReleaseManifest is not signature-checked here; signed manifests are
//! handled by `sbm-release` via TUF (`sbm-install release verify`).

use std::path::Path;

use serde::{Deserialize, Serialize};

use sbm_media::core_input::{MENU_LIMIT, UKI_LIMIT, root_type, slot_uki_path, verity_type};
use sbm_media::esp;
use sbm_media::gpt::{self, GptPartition};
use sbm_media::io::sha256_file;
use sbm_media::lock::arch_name;
use sbm_media::metadata::{MediaDescription, parse_sidecar, paths, validate_release_manifest};
use sbm_media::pe;
use sbm_media::safety::open_regular_input;
use sbm_media::verify::{VerifyOptions, verify_image};
use sbm_media::{MediaError, Result};
use sbm_protocol::{PROTOCOL_V1, RecoveryManifest, RecoverySlotDescriptor};
use sbm_types::{ComponentKind, CpuArch, RELEASE_MANIFEST_SCHEMA_VERSION_V1_1, ReleaseManifest};

#[derive(Debug, Clone, Default)]
pub struct MediaCheck<'a> {
    /// `sha256sum`-format sidecar published next to the image.
    pub sidecar: Option<&'a Path>,
    /// ReleaseManifest 1.1 (`release-manifest.v1.json`) that lists the image under `media`.
    pub release_manifest: Option<&'a Path>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePartition {
    pub role: String,
    pub number: u32,
    pub name: String,
    pub type_guid: String,
    pub partuuid: String,
    pub attributes: u64,
    pub first_lba: u64,
    pub sectors: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspPayload {
    pub media_path: String,
    pub size: u64,
    pub sha256: String,
    pub signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchPayload {
    pub arch: CpuArch,
    pub menu: EspPayload,
    pub uki: EspPayload,
    pub descriptor: RecoverySlotDescriptor,
    pub roothash: String,
    pub root: SourcePartition,
    pub verity: SourcePartition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedMedia {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub candidate: String,
    pub release_version: String,
    pub channel: String,
    pub fixture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub arches: Vec<ArchPayload>,
    /// `EFI/sbm/policy.json` exactly as published on the medium.
    pub policy_json: String,
    pub checks: Vec<String>,
}

impl VerifiedMedia {
    pub fn arch(&self, arch: CpuArch) -> Option<&ArchPayload> {
        self.arches.iter().find(|a| a.arch == arch)
    }
}

fn reject(what: &Path, reason: impl Into<String>) -> MediaError {
    MediaError::Input {
        what: what.display().to_string(),
        reason: reason.into(),
    }
}

/// Minimum protocol in a manifest must share our major version and not be
/// newer than what this installer speaks.
pub fn protocol_compatible(major: u16, minor: u16) -> std::result::Result<(), String> {
    if major != PROTOCOL_V1.major {
        return Err(format!(
            "release needs protocol {major}.{minor}; this installer speaks {}.{}",
            PROTOCOL_V1.major, PROTOCOL_V1.minor
        ));
    }
    if minor > PROTOCOL_V1.minor {
        return Err(format!(
            "release needs protocol {major}.{minor}, newer than this installer's {}.{}",
            PROTOCOL_V1.major, PROTOCOL_V1.minor
        ));
    }
    Ok(())
}

fn source(
    role: &str,
    p: &GptPartition,
    record_sha: Option<&String>,
    path: &Path,
) -> Result<SourcePartition> {
    let sha256 = record_sha.cloned().ok_or_else(|| {
        reject(
            path,
            format!("media.json has no digest for the {role} partition"),
        )
    })?;
    Ok(SourcePartition {
        role: role.into(),
        number: p.number,
        name: p.name.clone(),
        type_guid: p.type_guid.to_string(),
        partuuid: p.unique_guid.to_string(),
        attributes: p.attributes,
        first_lba: p.first_lba,
        sectors: p.sectors(),
        sha256,
    })
}

/// Verify a medium completely and describe what an install would copy.
pub fn verify_media(path: &Path, check: &MediaCheck<'_>) -> Result<VerifiedMedia> {
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| reject(path, "no file name"))?;
    let input = open_regular_input(path)?;
    let sha256 = sha256_file(&input.file).map_err(|e| MediaError::io(path, e))?;
    let mut checks = vec![format!("media: sha256 {sha256}, {} bytes", input.size)];

    if let Some(sidecar) = check.sidecar {
        let text = std::fs::read_to_string(sidecar).map_err(|e| MediaError::io(sidecar, e))?;
        let (hash, name) =
            parse_sidecar(&text).ok_or_else(|| reject(sidecar, "not a sha256sum line"))?;
        if hash != sha256 {
            return Err(MediaError::Digest {
                what: filename.clone(),
                expected: hash,
                actual: sha256,
            });
        }
        if name != filename {
            return Err(reject(
                sidecar,
                format!("sidecar names {name}, not {filename}"),
            ));
        }
        checks.push("media: sha256 sidecar matches".into());
    }

    let parsed_manifest = if let Some(manifest_path) = check.release_manifest {
        let bytes = std::fs::read(manifest_path).map_err(|e| MediaError::io(manifest_path, e))?;
        let manifest: ReleaseManifest = serde_json::from_slice(&bytes)?;
        validate_release_manifest(&manifest).map_err(|e| reject(manifest_path, e.to_string()))?;
        if manifest.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION_V1_1 {
            return Err(reject(
                manifest_path,
                format!("release manifest schema {}", manifest.schema_version),
            ));
        }
        protocol_compatible(
            manifest.minimum_protocol_major,
            manifest.minimum_protocol_minor,
        )
        .map_err(|r| reject(manifest_path, r))?;
        let entry = manifest
            .media
            .iter()
            .find(|m| m.filename == filename)
            .ok_or_else(|| reject(manifest_path, format!("lists no media named {filename}")))?;
        if entry.sha256 != sha256 || entry.size_bytes != input.size {
            return Err(MediaError::Digest {
                what: format!("{filename} (release manifest)"),
                expected: format!("{} / {} bytes", entry.sha256, entry.size_bytes),
                actual: format!("{sha256} / {} bytes", input.size),
            });
        }
        Some((manifest_path, manifest))
    } else {
        None
    };

    let report = verify_image(
        path,
        &VerifyOptions {
            expect_fixture: None,
            expect_target: None,
            expect_lab: false,
            skip_verity: false,
        },
    )?;
    checks.extend(report.checks.iter().cloned());

    let esp_part = &report.gpt.partitions[0];
    let read = |p: &str, limit: u64| -> Result<Vec<u8>> {
        esp::read_file(
            &input.file,
            esp_part.offset(),
            esp_part.size(),
            p,
            limit,
            "media ESP",
        )?
        .ok_or_else(|| reject(path, format!("medium lacks {p}")))
    };
    let media: MediaDescription = serde_json::from_slice(&read(paths::MEDIA, 1 << 20)?)?;
    let manifest: RecoveryManifest =
        serde_json::from_slice(&read(paths::RECOVERY_MANIFEST, 1 << 20)?)?;
    let policy_json = String::from_utf8(read(paths::POLICY, 1 << 20)?)
        .map_err(|_| reject(path, "policy.json is not UTF-8"))?;

    let mut arches = Vec::new();
    for a in &report.arches {
        let arch = match a.arch.as_str() {
            "x86_64" => CpuArch::X86_64,
            "aarch64" => CpuArch::Aarch64,
            other => return Err(reject(path, format!("unexpected architecture {other}"))),
        };
        let menu_path = match arch {
            CpuArch::Aarch64 => paths::BOOT_AA64,
            _ => paths::BOOT_X64,
        };
        let menu = read(menu_path, MENU_LIMIT)?;
        let uki_path = slot_uki_path("slot-a", arch);
        let uki = read(&uki_path, UKI_LIMIT)?;
        let descriptor = manifest
            .slots
            .iter()
            .find(|s| s.sha256.eq_ignore_ascii_case(&a.uki_sha256))
            .cloned()
            .ok_or_else(|| reject(path, format!("no recovery slot for {}", a.arch)))?;
        let find = |g: gpt::Guid| {
            report
                .gpt
                .partitions
                .iter()
                .find(|p| p.type_guid == g)
                .ok_or_else(|| reject(path, format!("no {} partition", a.arch)))
        };
        let record_sha = |p: &GptPartition| {
            media
                .partitions
                .iter()
                .find(|r| r.number == p.number)
                .and_then(|r| r.sha256.as_ref())
        };
        let root = find(root_type(arch))?;
        let verity = find(verity_type(arch))?;
        arches.push(ArchPayload {
            arch,
            menu: EspPayload {
                media_path: menu_path.into(),
                size: menu.len() as u64,
                sha256: a.menu_sha256.clone(),
                signed: pe::parse(&menu, menu_path)?.signed,
            },
            uki: EspPayload {
                media_path: uki_path.clone(),
                size: uki.len() as u64,
                sha256: a.uki_sha256.clone(),
                signed: pe::parse(&uki, &uki_path)?.signed,
            },
            descriptor,
            roothash: a.roothash.clone(),
            root: source("root", root, record_sha(root), path)?,
            verity: source("verity", verity, record_sha(verity), path)?,
        });
        checks.push(format!(
            "{}: payload extracted (menu {} bytes, UKI {} bytes, root {} sectors, verity {} sectors)",
            arch_name(arch),
            menu.len(),
            uki.len(),
            root.sectors(),
            verity.sectors()
        ));
    }

    if let Some((manifest_path, rm)) = &parsed_manifest {
        let actual_arches: Vec<CpuArch> = arches.iter().map(|a| a.arch).collect();
        let entry = rm
            .media
            .iter()
            .find(|m| m.filename == filename)
            .ok_or_else(|| reject(manifest_path, format!("lists no media named {filename}")))?;
        if entry.architectures != actual_arches {
            return Err(reject(
                manifest_path,
                format!(
                    "media entry {filename} declares architectures {:?}, but image contains {:?}",
                    entry.architectures, actual_arches
                ),
            ));
        }
        for payload in &arches {
            let uefi_art = rm
                .artifacts
                .iter()
                .find(|a| a.component == ComponentKind::SbmUefi && a.arch == payload.arch)
                .ok_or_else(|| {
                    reject(
                        manifest_path,
                        format!("missing SbmUefi artifact for {}", arch_name(payload.arch)),
                    )
                })?;
            if uefi_art.sha256 != payload.menu.sha256 || uefi_art.size_bytes != payload.menu.size {
                return Err(reject(
                    manifest_path,
                    format!(
                        "SbmUefi artifact for {} does not match the medium's menu binary",
                        arch_name(payload.arch)
                    ),
                ));
            }
            let uki_art = rm
                .artifacts
                .iter()
                .find(|a| a.component == ComponentKind::SbmCoreUki && a.arch == payload.arch)
                .ok_or_else(|| {
                    reject(
                        manifest_path,
                        format!(
                            "missing SbmCoreUki artifact for {}",
                            arch_name(payload.arch)
                        ),
                    )
                })?;
            if uki_art.sha256 != payload.uki.sha256 || uki_art.size_bytes != payload.uki.size {
                return Err(reject(
                    manifest_path,
                    format!(
                        "SbmCoreUki artifact for {} does not match the medium's recovery UKI",
                        arch_name(payload.arch)
                    ),
                ));
            }
        }
        checks.push(format!(
            "release manifest {}: media, architectures, and {} component artifact(s) verified; protocol {}.{} compatible (signature verification requires `sbm-install release verify`)",
            rm.release_version,
            arches.len() * 2,
            rm.minimum_protocol_major,
            rm.minimum_protocol_minor
        ));
    }

    // The bytes verified above must be the bytes that were hashed.
    let again = sha256_file(&input.file).map_err(|e| MediaError::io(path, e))?;
    if again != sha256 {
        return Err(reject(path, "medium changed while it was being verified"));
    }

    Ok(VerifiedMedia {
        filename,
        size_bytes: input.size,
        sha256,
        candidate: report.candidate.clone(),
        release_version: media.release_version.clone(),
        channel: media.channel.clone(),
        fixture: report.fixture,
        warning: media.warning.clone(),
        arches,
        policy_json,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_rules() {
        assert!(protocol_compatible(1, 0).is_ok());
        assert!(protocol_compatible(1, 1).is_err());
        assert!(protocol_compatible(2, 0).is_err());
        assert!(protocol_compatible(0, 9).is_err());
    }
}
