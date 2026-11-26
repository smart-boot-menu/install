# Implementation Plan — `smart-boot-menu/install`

This document records the architecture, workspace crate boundaries, milestone deliverables, and verification status for Smart Boot Menu's installer, media creator, and release tooling (`sbm-install`).

## Architecture & Workspace Layout

The workspace enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used)]` across all crates and separates read-only planning from image-file mutation at the crate boundary:

| Crate | Purpose | Write Capability |
|---|---|---|
| [`crates/sbm-media`](../crates/sbm-media) | Deterministic dual-arch GPT + FAT32 ESP assembly, dm-verity recomputation, PE/UKI inspection, lockfile verification, `ReleaseManifest` 1.1 emission, synthetic fixture builder | Writes only newly created image files / sidecars; rejects device paths |
| [`crates/sbm-plan`](../crates/sbm-plan) | Read-only disk/GPT discovery, stable disk identity, existing-ESP scanning (bootloaders, BitLocker, LUKS, Apple APFS/Recovery/iSCPreboot), install/uninstall planning, safety gates, backup planning | **Strictly read-only** (enforced by static audit test [`tests/read_only.rs`](../crates/sbm-plan/tests/read_only.rs)) |
| [`crates/sbm-exec`](../crates/sbm-exec) | Image-file-only plan execution, pre-write MBR/GPT/ESP backup, fsynced JSONL operation log, fault/crash injection, post-write dm-verity verification, automatic rollback and restore | Writes **ordinary regular files only** (`TargetImage::open` rejects device nodes, `/dev/*`, symlinks) |
| [`crates/sbm-release`](../crates/sbm-release) | Development-key TUF v1.0.33 release signing & verification (`tough`), Spec 07 `ReleaseManifest` compatibility checks, A/B recovery slot update & rollback on image files | Writes ordinary regular files / local TUF output directories only |
| [`crates/sbm-install`](../crates/sbm-install) | Unified CLI exposing `media`, `disk`, `plan`, `exec`, `release`, and `update` subcommands | Delegates to the crates above |

## Milestone Phases & Current Status

### Phase 1 — Integrated Reproducible Dual-Arch USB Media (`Verified`)
- Deterministic single dual-arch (`x86_64` + `aarch64`) GPT disk image with FAT32 ESP, `sbm-uefi`, `sbm-core` (root EROFS + dm-verity + UKIs), `\EFI\sbm\recovery\manifest.json`, `\EFI\sbm\policy.json`, and `\EFI\sbm\media.json`.
- Two lockfiles maintained:
  - [`media/0.0.1-fixture.lock.toml`](../media/0.0.1-fixture.lock.toml): deterministic fixture Core build verified bit-for-bit reproducible (`scripts/check-reproducible.sh`) and booted in `sbm-lab` on both `aarch64` and `x86_64`.
  - [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml): integrated release candidate combining real `sbm-uefi` (`562b2276`) and real mkosi-built Fedora 45 `sbm-core` (`0a49e452` + local build tweaks), fully dm-verity verified and tested in `sbm-lab` on QCOW2 overlays.
- Output artifacts: `.raw`, `.raw.zst`, `.sha256` sidecars, `release-manifest.json` (Spec 07 schema `1.1`), and `build-receipt.json`.

### Phase 2 — Installer Foundation (Image Files Only) (`Verified`)
- Read-only discovery (`sbm-install disk inspect`) covering GPT/MBR validation, stable disk identity, existing OS/bootloader detection (Windows Boot Manager, GRUB, systemd-boot, shim, rEFInd, Apple APFS/iSCPreboot), BitLocker/LUKS/hibernation/Apple-protected layout detection.
- Dry-run planning (`sbm-install plan install|uninstall`) producing deterministic JSON plans containing `sbm_types::StorageOperationPlan`, space calculations, preservation lists, backup manifests, and safety gates (`bitlocker-recovery-key`, `secure-boot`, `apple-protected`, `small-esp`, `multi-esp`, etc.).
- Strictly separated image-file execution (`sbm-install exec install|uninstall|restore`) with pre-write backup, append-only fsynced JSONL log, post-write dm-verity verification, automatic rollback on error, and explicit `--confirm <plan_id>` + `--ack <gate>` enforcement.

### Phase 3 — Safety Research (`Completed`)
- Documented in [`docs/SAFETY.md`](SAFETY.md): Secure Boot, BitLocker & TPM PCRs, ESP capacity (especially 100 MiB Windows ESPs vs ~75–81 MiB real UKIs), Windows Fast Startup & hibernation, Linux bootloader coexistence, multi-disk / multi-ESP ambiguity, UEFI NVRAM limits, power-loss behavior & write ordering, Apple-protected layouts (`sbm-as` delegation), and an explicit capability matrix.

### Phase 4 — Signed Releases, Compatibility & A/B Slot Updates (`Prototype Verified on Image Files`)
- Development-signed TUF repositories via `tough` (`sbm-install release dev-publish|verify`), with hard key-scope separation (`KeyScope::Development` rejected unless explicitly opted in; production requires an offline threshold root ceremony).
- Spec 07 compatibility gate (`ProtocolVersion`, channel policy, architecture coverage, SBAT generation floor, monotonic TUF targets version floor).
- A/B recovery slot update (`slot-a` <-> `slot-b`), dm-verity-checked rollback with unhealthy-slot marking, and clean multi-slot uninstall returning the target GPT table to its pre-install SHA-256.

### Deferred to Later Milestones (Explicitly Not Implemented Here)
- Writing to physical block devices or raw disk paths (blocked at open time).
- Mutating host UEFI NVRAM variables (`BootXXXX`, `BootOrder`, `BootNext`).
- Native Apple Silicon installation (delegated to `smart-boot-menu/sbm-as`; see [`docs/apple-silicon.md`](apple-silicon.md)).
- Production offline root TUF ceremony and Secure Boot shim/MOK production signing.
- Automatic partition shrinking (never performed; requires existing free extents).

## Interface Coordination Notes

- `sbm-common` (`57e9b3d4`) `StorageOp::CreatePartition` does not currently carry `unique_guid` (needed for systemd Discoverable Partitions Specification roothash-derived PARTUUIDs) or GPT `attributes` (needed for read-only attribute bit 60), and `SetPartitionFlags` uses an opaque `flags` list. `sbm-plan` records canonical `StorageOperationPlan` entries plus typed `NewPartition` records; an Interface Change Protocol proposal is filed upstream as [`smart-boot-menu/sbm-common#2`](https://github.com/smart-boot-menu/sbm-common/issues/2).
