//! Standalone CLI & shared protocol library for **SBM Manager**.
//!
//! `sbm-manager-cli` does 100% of the real host work:
//! - strictly enumerating external, physical, removable USB drives,
//! - discovering and verifying SBM `.raw.zst` / `.raw` images against
//!   `release-manifest.v1.json` and `.sha256` sidecars,
//! - discovering modular bundle catalogs (UI presets, ADR-012 profiles,
//!   recovery tools, and real `hardware-logos` AVIF/QOI badges),
//! - streaming compressed or raw images directly to raw block devices with
//!   simultaneous SHA-256 verification, read-back verification, verified ESP
//!   bundle overlay (`EFI/SBM/bundle.json`, `EFI/SBM/cache/logos/*.qoi`,
//!   `EFI/SBM/wifi.json`, `EFI/SBM/remote.json`), safe eject, and automatic
//!   diagnostic error reports,
//! - host Wi-Fi detection (`current-wifi`), paired stick registry (`list-sticks`),
//!   headless SSH + diagnostics (`remote`), and `esp32-bios`-inspired
//!   authenticated LAN OTA updates (`ota`).

pub mod bundle;
pub mod disks;
pub mod flash;
pub mod images;
pub mod model;
pub mod remote;
pub mod report;
pub mod wifi;

/// Compile-time software version following the `g-ai/versioning` standard (`YY.MM.DD#N`).
pub const SBM_VERSION: &str = env!("SBM_VERSION");

/// Compile-time 12-char Git commit identity with `-dirty` suffix per `g-ai/versioning`.
pub const SBM_SOURCE_VERSION: &str = env!("SBM_SOURCE_VERSION");
