# Agent 07 Handoff — `smart-boot-menu/install`

**Date:** 2026-11-26  
**Owner Role:** Agent 07 — Installer, Updater & Distribution (`smart-boot-menu/install`)  
**Workspace Verification:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (**61 / 61 passed**).

## Completed Deliverables

### Phase 1 — Deterministic Dual-Arch Boot Media (`Verified`)
- [`crates/sbm-media`](crates/sbm-media): Pure-Rust (`#![forbid(unsafe_code)]`) deterministic GPT + FAT32 ESP + DPS PARTUUID + dm-verity assembler and verifier.
- [`media/0.0.1-fixture.lock.toml`](media/0.0.1-fixture.lock.toml) + [`scripts/fetch-inputs.sh`](scripts/fetch-inputs.sh), [`scripts/build-media.sh`](scripts/build-media.sh), [`scripts/check-reproducible.sh`](scripts/check-reproducible.sh): verified bit-for-bit reproducible across two builds and booted in `sbm-lab` on both `aarch64` and `x86_64`.
- [`media/0.0.1.lock.toml`](media/0.0.1.lock.toml): pins real committed `sbm-uefi` (`562b2276`) and real mkosi-built Fedora 45 `sbm-core` images (`x86_64` and `aarch64`). Assembled `sbm-0.0.1-uefi-dualarch.raw` (`c7ff8cc1...`, 2.06 GiB) passed full `media verify` and booted end-to-end (`sbm-uefi` -> `SBM Core Slot A` -> `systemd-veritysetup@root` -> EROFS root -> `sbm-cored` -> `sbm-core login:`) on **both `aarch64` (HVF) and `x86_64` (TCG)** using the exact same unchanged `.raw` image behind disposable QCOW2 overlays.

### Phase 2 — Image-File-Only Installer Foundation (`Verified`)
- [`crates/sbm-plan`](crates/sbm-plan): Strictly read-only discovery, stable disk identity, existing-ESP bootloader & encryption scanning, install/uninstall planning, safety gates, and backup manifests. Static audit test [`crates/sbm-plan/tests/read_only.rs`](crates/sbm-plan/tests/read_only.rs) enforces zero write APIs.
- [`crates/sbm-exec`](crates/sbm-exec): Strictly separated image-file-only execution (`TargetImage::open` rejects device nodes, `/dev/*`, symlinks), pre-write MBR/GPT/ESP backup, append-only fsynced JSONL operation log, dm-verity post-verification, fault/crash injection, automatic rollback, and backup restore.
- End-to-end tests in [`crates/sbm-exec/tests/e2e.rs`](crates/sbm-exec/tests/e2e.rs) (8 tests) and [`crates/sbm-install/tests/cli.rs`](crates/sbm-install/tests/cli.rs) (1 test).

### Phase 3 — Safety Research (`Completed`)
- [`docs/SAFETY.md`](docs/SAFETY.md): Covers Secure Boot, BitLocker & TPM PCRs, ESP capacity (including 100 MiB Windows ESPs vs ~75–81 MiB real UKIs), Windows Fast Startup & hibernation, Linux bootloaders & LUKS, multi-disk / multi-ESP ambiguity, UEFI NVRAM limits, power-loss write ordering, Apple-protected layouts (`sbm-as` delegation), host-disk safeguards, and an honest capability matrix.

### Phase 4 — Signed Releases, Compatibility & A/B Slot Updates (`Prototype Verified on Image Files`)
- [`crates/sbm-release`](crates/sbm-release) + [`crates/sbm-install/src/release_cmd.rs`](crates/sbm-install/src/release_cmd.rs):
  - Development-key TUF v1.0.33 publishing & verification via `tough` (`sbm-install release dev-publish|verify`), strictly separated from production keys (`KeyScope::Development` rejected unless `--allow-dev-keys` is explicitly passed; key directory must stay outside repo output).
  - Spec 07 compatibility checks (`ProtocolVersion`, channel allowlist, architecture coverage, SBAT generation floor, monotonic TUF targets version floor).
  - A/B recovery slot update (`slot-a` <-> `slot-b`), dm-verity-verified rollback with unhealthy-slot marking, and clean multi-slot uninstall removing all 4 SBM partitions and restoring the pre-install GPT `table_sha256`.
  - Integration tests in [`crates/sbm-release/tests/release_ab.rs`](crates/sbm-release/tests/release_ab.rs) plus CLI smoke test on real `0.0.1` `release-manifest.json`.

### Documentation & Evidence
- [`README.md`](README.md), [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md), [`docs/IMAGE_LAYOUT.md`](docs/IMAGE_LAYOUT.md), [`docs/BUILD.md`](docs/BUILD.md), [`docs/INSPECT.md`](docs/INSPECT.md), [`docs/SAFETY.md`](docs/SAFETY.md), [`docs/RELEASES.md`](docs/RELEASES.md), [`docs/FLASHING.md`](docs/FLASHING.md), [`docs/apple-silicon.md`](docs/apple-silicon.md).
- [`docs/evidence/2026-11-26-integrated-media-lab.md`](docs/evidence/2026-11-26-integrated-media-lab.md) + verified screenshots under [`screenshots/`](screenshots/).

## Upstream Coordination

- **`smart-boot-menu/sbm-common#2`:** Filed Interface Change Protocol proposal for `StorageOp::CreatePartition` (`unique_guid`, `attributes`) and `SetPartitionFlags` drift between Spec 04 and `sbm-types`.
- **`smart-boot-menu/install#1`:** Updated with 0.0.1 dual-arch assembly & verification summary.
- **`smart-boot-menu/sbm-lab#2`:** Shared verified dual-arch `0.0.1` artifact details, DPS PARTUUIDs, boot markers, and `virtio-gpu` observation for Agent 03's integration tier.

## Explicitly Unverified / Deferred Items (Next Milestone)

1. **Physical hardware testing:** Only QEMU/OVMF (`hvf` + `tcg`) runs have been executed (`N = 1` functional checks). Physical x86_64 and aarch64 laptop USB boot remains unverified.
2. **Physical block-device writes & host UEFI NVRAM (`BootXXXX`/`BootOrder`) updates:** Intentionally refused in this milestone.
3. **Production TUF signing & Secure Boot signing:** Production offline threshold root ceremony, HTTPS transport in `tough`, and Secure Boot `shim`/PE signing are not yet held; `0.0.1` binaries are unsigned.
4. **Clean committed `sbm-core` release tag:** The real `sbm-core` images pinned by digest in `media/0.0.1.lock.toml` were built from `0a49e45211` plus local uncommitted adjustments; once `sbm-core` commits and tags its `0.0.1` images, refresh `media/0.0.1.lock.toml` and rebuild.
5. **Graphical `virtio-gpu` session gate:** `sbm-uefi-{aarch64,x86_64}` lab profiles use `ramfb`/`VGA`, where `sbm-session` (`labwc`) restarts; graphical `sbm-shell` + GParted + reboot-back-to-SBM integration testing belongs in `sbm-lab#2`.
6. **Native Apple Silicon installation:** Delegated to `smart-boot-menu/sbm-as` per [`docs/apple-silicon.md`](docs/apple-silicon.md).
