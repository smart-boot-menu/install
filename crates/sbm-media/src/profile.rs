//! Declarative distribution profiles and target architecture selection.
//!
//! Per ADR-009 (2026-11-26 amendment), architecture-specific UEFI media
//! (`x86_64` and `aarch64`) are the primary recommended release artifacts and
//! are qualified independently. The combined `dualarch` image remains supported
//! as an optional experimental preset rather than a separate pipeline.
//!
//! Per ADR-012, distribution profiles are validated configuration presets over
//! a single architecture-aware assembly pipeline. SBM 0.0.1 implements
//! `offline-full`; future profiles (`efi-only`, `net-ondemand`, `cached-usb`,
//! `cached-ssd`, `ram-only`, `modular-custom`) are recognised in the schema
//! and fail closed with a clear deferral message until their milestones land.

use sbm_types::CpuArch;
use serde::{Deserialize, Serialize};

use crate::error::{MediaError, Result};
use crate::esp::{MIN_DUAL_ARCH_ESP_BYTES, MIN_FREE_BYTES, MIN_SINGLE_ARCH_ESP_BYTES};
use crate::io::MIB;
use crate::metadata::EXPERIMENTAL_DUALARCH_WARNING;

/// Architecture target set for one assembled boot medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MediaTarget {
    /// Recommended primary `x86_64` UEFI medium (3 GPT partitions).
    #[serde(rename = "x86_64")]
    X86_64,
    /// Recommended primary generic `aarch64` UEFI medium (3 GPT partitions).
    #[serde(rename = "aarch64")]
    Aarch64,
    /// Optional experimental universal dual-architecture medium (5 GPT partitions).
    #[serde(rename = "dualarch")]
    DualArch,
}

impl MediaTarget {
    pub const ALL: [MediaTarget; 3] = [Self::X86_64, Self::Aarch64, Self::DualArch];

    /// Resolve the host's native architecture target.
    pub fn native() -> Option<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// Parse a target selector (`x86_64`, `aarch64`, `dualarch`, or `native`).
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "x86-64" | "amd64" | "x64" => Some(Self::X86_64),
            "aarch64" | "arm64" | "aa64" => Some(Self::Aarch64),
            "dualarch" | "dual-arch" | "dual" | "universal" => Some(Self::DualArch),
            "native" | "host" => Self::native(),
            _ => None,
        }
    }

    /// Infer the target from an ordered slice of architectures.
    pub fn from_arches(arches: &[CpuArch]) -> Option<Self> {
        match arches {
            [CpuArch::X86_64] => Some(Self::X86_64),
            [CpuArch::Aarch64] => Some(Self::Aarch64),
            [CpuArch::X86_64, CpuArch::Aarch64] | [CpuArch::Aarch64, CpuArch::X86_64] => {
                Some(Self::DualArch)
            }
            _ => None,
        }
    }

    /// Canonical filename slug per Spec 07 §17.
    pub fn slug(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::DualArch => "dualarch",
        }
    }

    /// Architectures included in this target, in canonical GPT partition order.
    pub fn arches(self) -> &'static [CpuArch] {
        match self {
            Self::X86_64 => &[CpuArch::X86_64],
            Self::Aarch64 => &[CpuArch::Aarch64],
            Self::DualArch => &[CpuArch::X86_64, CpuArch::Aarch64],
        }
    }

    /// Whether this target is marked experimental (non-gating per ADR-009).
    pub fn is_experimental(self) -> bool {
        matches!(self, Self::DualArch)
    }

    /// Minimum ESP size per Spec 03 §9 (256 MiB single-arch, 512 MiB dual-arch).
    pub fn min_esp_bytes(self) -> u64 {
        match self {
            Self::X86_64 | Self::Aarch64 => MIN_SINGLE_ARCH_ESP_BYTES,
            Self::DualArch => MIN_DUAL_ARCH_ESP_BYTES,
        }
    }

    /// Expected number of GPT partitions in an `offline-full` medium.
    pub fn expected_partitions(self) -> usize {
        1 + 2 * self.arches().len()
    }
}

/// Distribution profile preset identifiers from ADR-012 and Spec 03 §9a.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DistributionProfile {
    /// Complete offline recovery medium (UEFI menu + native UKI + EROFS root + dm-verity).
    #[default]
    OfflineFull,
    /// Future profile: lightweight UEFI menu only, no bundled recovery root.
    EfiOnly,
    /// Future profile: UEFI menu + on-demand network recovery bootstrap.
    NetOnDemand,
    /// Future profile: verified local recovery cache on removable USB storage.
    CachedUsb,
    /// Future profile: verified local recovery cache on an explicitly authorised SSD partition.
    CachedSsd,
    /// Future profile: ephemeral RAM-only recovery session with no persistent disk writes.
    RamOnly,
    /// Future profile: offline base plus explicitly selected signed `systemd-sysext` modules.
    ModularCustom,
}

impl DistributionProfile {
    pub const ALL: [DistributionProfile; 7] = [
        Self::OfflineFull,
        Self::EfiOnly,
        Self::NetOnDemand,
        Self::CachedUsb,
        Self::CachedSsd,
        Self::RamOnly,
        Self::ModularCustom,
    ];

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "offline-full" | "offline" => Some(Self::OfflineFull),
            "efi-only" => Some(Self::EfiOnly),
            "net-ondemand" => Some(Self::NetOnDemand),
            "cached-usb" => Some(Self::CachedUsb),
            "cached-ssd" => Some(Self::CachedSsd),
            "ram-only" => Some(Self::RamOnly),
            "modular-custom" => Some(Self::ModularCustom),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OfflineFull => "offline-full",
            Self::EfiOnly => "efi-only",
            Self::NetOnDemand => "net-ondemand",
            Self::CachedUsb => "cached-usb",
            Self::CachedSsd => "cached-ssd",
            Self::RamOnly => "ram-only",
            Self::ModularCustom => "modular-custom",
        }
    }

    pub fn is_supported_in_0_0_1(self) -> bool {
        matches!(self, Self::OfflineFull)
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::OfflineFull => {
                "Complete offline UEFI boot + dm-verity EROFS recovery medium (supported in 0.0.1)"
            }
            Self::EfiOnly => {
                "UEFI menu only without local recovery partitions (deferred beyond 0.0.1 per ADR-012)"
            }
            Self::NetOnDemand => {
                "UEFI menu with on-demand network recovery bootstrap (deferred beyond 0.0.1 per ADR-012)"
            }
            Self::CachedUsb => {
                "Verified local recovery cache on removable USB media (deferred beyond 0.0.1 per ADR-012)"
            }
            Self::CachedSsd => {
                "Verified local recovery cache on authorised internal SSD (deferred beyond 0.0.1 per ADR-012)"
            }
            Self::RamOnly => {
                "Ephemeral RAM-only recovery session with no disk persistence (deferred beyond 0.0.1 per ADR-012)"
            }
            Self::ModularCustom => {
                "Offline base with custom signed systemd-sysext modules (deferred beyond 0.0.1 per ADR-012)"
            }
        }
    }
}

/// Validated declarative configuration preset driving the single media assembler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePreset {
    pub profile: DistributionProfile,
    pub target: MediaTarget,
    pub experimental: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental_warning: Option<String>,
    pub includes_recovery_partitions: bool,
    pub includes_network_bootstrap: bool,
    pub includes_sysext_modules: bool,
    pub min_esp_bytes: u64,
    pub min_free_esp_bytes: u64,
}

impl ProfilePreset {
    /// Validate and resolve a `(profile, target, esp_mib_override)` configuration preset.
    pub fn resolve(
        profile: DistributionProfile,
        target: MediaTarget,
        esp_mib_override: Option<u64>,
    ) -> Result<Self> {
        if !profile.is_supported_in_0_0_1() {
            return Err(MediaError::input(
                "profile",
                format!(
                    "profile {:?} is defined by ADR-012 for a later milestone and is not assembled in 0.0.1; use \"offline-full\"",
                    profile.as_str()
                ),
            ));
        }
        let floor = target.min_esp_bytes();
        let min_esp_bytes = match esp_mib_override {
            Some(mib) => {
                let bytes = mib
                    .checked_mul(MIB)
                    .ok_or_else(|| MediaError::input("esp_mib", "ESP size overflow"))?;
                if bytes < floor {
                    return Err(MediaError::input(
                        "esp_mib",
                        format!(
                            "{mib} MiB is below the Spec 03 minimum ({} MiB) for {} media",
                            floor / MIB,
                            target.slug()
                        ),
                    ));
                }
                bytes
            }
            None => floor,
        };
        let experimental = target.is_experimental();
        Ok(ProfilePreset {
            profile,
            target,
            experimental,
            experimental_warning: experimental.then(|| EXPERIMENTAL_DUALARCH_WARNING.to_string()),
            includes_recovery_partitions: true,
            includes_network_bootstrap: false,
            includes_sysext_modules: false,
            min_esp_bytes,
            min_free_esp_bytes: MIN_FREE_BYTES,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets_and_profiles() {
        assert_eq!(MediaTarget::parse("x86_64"), Some(MediaTarget::X86_64));
        assert_eq!(MediaTarget::parse("arm64"), Some(MediaTarget::Aarch64));
        assert_eq!(MediaTarget::parse("dualarch"), Some(MediaTarget::DualArch));
        assert_eq!(MediaTarget::parse("universal"), Some(MediaTarget::DualArch));
        assert_eq!(MediaTarget::parse("mips"), None);

        assert_eq!(
            DistributionProfile::parse("offline-full"),
            Some(DistributionProfile::OfflineFull)
        );
        assert_eq!(
            DistributionProfile::parse("efi-only"),
            Some(DistributionProfile::EfiOnly)
        );
        assert_eq!(DistributionProfile::parse("unknown"), None);
    }

    #[test]
    fn resolves_presets_and_enforces_safeguards() {
        let x86 =
            ProfilePreset::resolve(DistributionProfile::OfflineFull, MediaTarget::X86_64, None)
                .expect("x86");
        assert!(!x86.experimental);
        assert_eq!(x86.min_esp_bytes, 256 * MIB);

        let dual = ProfilePreset::resolve(
            DistributionProfile::OfflineFull,
            MediaTarget::DualArch,
            None,
        )
        .expect("dual");
        assert!(dual.experimental);
        assert!(dual.experimental_warning.is_some());
        assert_eq!(dual.min_esp_bytes, 512 * MIB);

        // Cannot bypass Spec 03 ESP minimums.
        assert!(
            ProfilePreset::resolve(
                DistributionProfile::OfflineFull,
                MediaTarget::X86_64,
                Some(128)
            )
            .is_err()
        );
        assert!(
            ProfilePreset::resolve(
                DistributionProfile::OfflineFull,
                MediaTarget::DualArch,
                Some(256)
            )
            .is_err()
        );

        // Future ADR-012 profiles fail closed clearly in 0.0.1.
        for deferred in [
            DistributionProfile::EfiOnly,
            DistributionProfile::NetOnDemand,
            DistributionProfile::CachedUsb,
            DistributionProfile::CachedSsd,
            DistributionProfile::RamOnly,
            DistributionProfile::ModularCustom,
        ] {
            let err = ProfilePreset::resolve(deferred, MediaTarget::X86_64, None)
                .expect_err("deferred profile must be rejected");
            assert!(err.to_string().contains("ADR-012"), "{err}");
        }
    }
}
