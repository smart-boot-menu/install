# Implementation Plan — `smart-boot-menu/install`

This document records the architecture, workspace crate boundaries, ADR-010 build-vs-reuse decisions, milestone deliverables, and verification status for Smart Boot Menu's media assembler, installer foundation, and release tooling (`sbm-install`).

## Architecture & Workspace Layout

The workspace enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used)]` across all crates and separates read-only planning from image-file mutation at the crate boundary:

| Crate | Purpose | Write Capability |
|---|---|---|
| [`crates/sbm-media`](../crates/sbm-media) | Single architecture-aware GPT + FAT32 ESP assembler & verifier (`x86_64`, `aarch64`, optional experimental `dualarch`), ADR-012 profile presets, dm-verity recomputation, PE/UKI/SBAT inspection, lockfile & package provenance verification, complete `release-manifest.v1.json` (schema `1.1`) & `build-receipt.json` emission, synthetic fixture builder | Writes only newly created image files / sidecars; rejects device paths and symlinks |
| [`crates/sbm-plan`](../crates/sbm-plan) | Read-only disk/GPT discovery, stable disk identity, existing-ESP scanning (bootloaders, BitLocker, LUKS, Apple APFS/Recovery/iSCPreboot), `release-manifest.v1.json` media & embedded EFI artifact cross-verification, install/uninstall planning, safety gates, backup planning | **Strictly read-only** (enforced by static audit test [`tests/read_only.rs`](../crates/sbm-plan/tests/read_only.rs)) |
| [`crates/sbm-exec`](../crates/sbm-exec) | Image-file-only plan execution, pre-write MBR/GPT/ESP backup, fsynced JSONL operation log, fault/crash injection, post-write dm-verity verification, automatic rollback and restore | Writes **ordinary regular files only** (`TargetImage::open` rejects device nodes, `/dev/*`, symlinks) |
| [`crates/sbm-release`](../crates/sbm-release) | Development-key TUF v1.0.33 release signing & verification (`tough`), Spec 07 `ReleaseManifest` validation & compatibility checks (SBAT floor, architecture coverage, key-scope separation), A/B recovery slot update & rollback on image files | Writes ordinary regular files / local TUF output directories only |
| [`crates/sbm-install`](../crates/sbm-install) | Unified CLI exposing `media` (`build`, `verify`, `inspect`, `cat`, `check-lock`, `check-core`, `profiles`, `fixture-core`), `disk`, `plan`, `exec`, `release`, and `update` subcommands | Delegates to the crates above |

## Build-vs-Reuse Justification (ADR-010)

Per ADR-010, `install` reuses standard crates and shared SBM contracts wherever possible and only writes custom code where deterministic, unprivileged, cross-platform image-file guarantees require it:

| Capability | Choice | Justification |
|---|---|---|
| Shared types & schemas (`ReleaseManifest`, `RecoveryManifest`, `BootPolicy`, `StorageOperationPlan`, `CpuArch`) | **Reuse** `sbm-types` & `sbm-protocol` (`smart-boot-menu/sbm-common`) | Single source of truth across `sbm-uefi`, `sbm-core`, `sbm-lab`, and `install`; avoids schema drift. |
| TUF repository signing, verification & anti-rollback | **Reuse** `tough` (AWS TUF v1.0.33) + `ed25519-dalek` / `ring` | Battle-tested TUF implementation; avoids writing custom TUF metadata cryptography or verification logic. |
| FAT32 filesystem creation & read-only access | **Reuse** `fatfs` over bounded `Slice` | Cross-platform, pure-Rust, rootless FAT32 formatting/reading with deterministic `TimeProvider` and zero host mount/loop dependencies. Shared via `sbm-media::esp` with `sbm-lab`. |
| Compression & hashing | **Reuse** `zstd` (deterministic single-threaded `nbWorkers=0`), `sha2`, `crc32fast`, `uuid` | Standard audited implementations. |
| Package & OS image construction | **Reuse** upstream `mkosi` outputs from `sbm-core` | `install` never builds Linux packages or filesystems; it consumes immutable `sbm-core` `.raw` disks and pins their companion mkosi `.manifest` JSON / license TSVs for provenance. |
| Single architecture-aware GPT/verity/PE/SBAT assembler (`sbm-media`) | **Custom pure-Rust (`#![forbid(unsafe_code)]`)** | `mkosi`/`repart`/`sfdisk`/`veritysetup` are Linux-only or require host tools with non-deterministic timestamps/GUIDs. A ~2,000-line pure-Rust assembler produces bit-identical images on macOS & Linux without root or block-device access, and also powers `sbm-lab`'s shared GPT/FAT helpers. |

## Distribution Policy & Profile Architecture (ADR-009 Amendment & ADR-012)

- **Primary recommended media (independently qualified):**
  - `x86_64` (`sbm-<ver>-uefi-x86_64.raw`) — 3 GPT partitions (`esp` 256 MiB FAT32 + `root-x86-64` + `root-x86-64-verity`).
  - `aarch64` (`sbm-<ver>-uefi-aarch64.raw`) — 3 GPT partitions (`esp` 256 MiB FAT32 + `root-arm64` + `root-arm64-verity`).
- **Optional experimental media (non-gating):**
  - `dualarch` (`sbm-<ver>-uefi-dualarch.raw`) — 5 GPT partitions (`esp` 512 MiB FAT32 + both arches' root/verity), emitted through the exact same architecture-aware pipeline with explicit experimental warnings.
- **ADR-012 distribution profiles (`sbm-install media profiles`):**
  - `offline-full` — **supported in 0.0.1** (complete self-contained offline recovery medium).
  - `efi-only`, `net-ondemand`, `cached-usb`, `cached-ssd`, `ram-only`, `modular-custom` — **recognized declarative presets, explicitly deferred beyond 0.0.1** (fail closed with clear ADR-012 guidance; no premature network bootstrap, `systemd-sysext` lifecycle, or desktop app code).

## Milestone Phases & Current Status

### Phase 1 — Architecture-Specific & Optional Dual-Arch Reproducible Media (`Verified`)
- Single architecture-aware assembler supporting `x86_64`, `aarch64`, and optional experimental `dualarch` from declarative lockfiles (both single-arch and multi-arch lockfiles supported).
- Architecture isolation enforced during assembly and verification: single-arch ESPs contain only native `BOOT{X64,AA64}.EFI` and native `sbm-core-<arch>.efi`, and `media verify --arch` rejects mismatches or foreign EFI files.
- Complete release metadata:
  - Canonical `release-manifest.v1.json` (Spec 07 schema `1.1`) with populated `artifacts` (`sbm-uefi` + `sbm-core-uki`, exact sizes, SHA-256 digests, parsed `.sbat` generations) and architecture-specific `media` records.
  - Complete `build-receipt.json` with compile-time toolchain provenance (`rustc_version`, `build_target`, `zstd_library`), verified mkosi package provenance (`distribution`, `release`, `package_count`, manifest SHA-256), parsed `.sbat` rows, conservative PE Authenticode inspection (`unsigned` vs `unverified-signature-present`; never claims production Secure Boot trust), trust boundary disclosure, and exact build/verify commands.

### Phase 2 — Installer Foundation (Image Files Only) (`Verified`)
- Strictly read-only `sbm-plan` discovery, planning, safety gates, and `release-manifest.v1.json` artifact verification.
- Strictly separated image-file-only `sbm-exec` execution with pre-write backup, fsynced JSONL log, dm-verity post-verification, fault/crash injection, automatic rollback, and backup restore.

### Phase 3 — Safety Research (`Completed`)
- Documented in [`docs/SAFETY.md`](SAFETY.md).

### Phase 4 — Signed Releases, Compatibility & A/B Slot Updates (`Prototype Verified on Image Files`)
- Development-signed TUF repositories (`sbm-install release dev-publish|verify`) rejecting incomplete `release-manifest.v1.json` files before signing and enforcing strict dev-vs-prod key separation (`KeyScope::Development` refused unless `--allow-dev-keys` is passed).
- Spec 07 compatibility gate (`ProtocolVersion`, channel allowlist, architecture coverage, fail-closed `--min-sbat-generation`, monotonic TUF targets version floor, explicit `secure_boot_production_claimed: false`).
- A/B recovery slot update (`slot-a` <-> `slot-b`), dm-verity-verified rollback, and clean multi-slot uninstall on ordinary image files.

### Explicitly Deferred Beyond 0.0.1
- Physical internal SSD installer (`install#2`, 0.0.2) and `SBM Manager` desktop provisioning app (`install#3`, 0.0.3).
- Writing to physical block devices or mutating host UEFI NVRAM (`BootXXXX`, `BootOrder`, `BootNext`).
- Native Apple Silicon installation (delegated to `smart-boot-menu/sbm-as`; see [`docs/apple-silicon.md`](apple-silicon.md)).
- Production offline threshold TUF root ceremony and production Secure Boot shim/PE signing.
- Network bootstrap (`net-ondemand`), module lifecycle (`systemd-sysext`), and automatic partition shrinking.
