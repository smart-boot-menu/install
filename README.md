# Cross-Platform SBM Installer, Updater & Media Creator (`install`)

Cross-platform Rust workspace (`sbm-install`) for building reproducible dual-architecture Smart Boot Menu boot media, inspecting target disk images read-only, planning and executing image-file-only installs/uninstalls, and signing/verifying development TUF releases with A/B recovery slot updates.

> **Status (SBM 0.0.1 Milestone):** Phases 1–4 are implemented and verified on disk image files and in `sbm-lab` QEMU/OVMF VMs (`aarch64` HVF and `x86_64` TCG). **Physical block-device writes, host UEFI NVRAM mutations, production offline TUF signing, and native Apple Silicon installation are intentionally blocked/deferred** in this milestone.

## Workspace Crates

- [`crates/sbm-media`](crates/sbm-media): Deterministic dual-arch (`x86_64` + `aarch64`) GPT + FAT32 ESP assembler, dm-verity recomputation, PE/UKI inspection, lockfile verification, `ReleaseManifest` 1.1 emission, synthetic fixture builder.
- [`crates/sbm-plan`](crates/sbm-plan): Strictly read-only target discovery, stable disk identity, existing-ESP bootloader/encryption inspection, install/uninstall planning, safety gates, and backup manifests (verified write-free by [`tests/read_only.rs`](crates/sbm-plan/tests/read_only.rs)).
- [`crates/sbm-exec`](crates/sbm-exec): Strictly separated image-file-only executor with pre-write MBR/GPT/ESP backup, fsynced JSONL operation log, dm-verity post-verification, fault/crash injection, automatic rollback, and backup restore.
- [`crates/sbm-release`](crates/sbm-release): Development-key TUF v1.0.33 signing & verification (`tough`), Spec 07 compatibility checks, and A/B recovery slot update & rollback on ordinary disk image files.
- [`crates/sbm-install`](crates/sbm-install): Unified CLI (`media`, `disk`, `plan`, `exec`, `release`, `update`).

## Quick Start

```bash
# Run formatting, clippy (-D warnings), and all unit + integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Stage fixture inputs, assemble dual-arch fixture image, and verify determinism
./scripts/fetch-inputs.sh
./scripts/build-media.sh media/0.0.1-fixture.lock.toml build/out/fixture
./scripts/check-reproducible.sh media/0.0.1-fixture.lock.toml
```

## Documentation

- [Implementation Plan & Crate Architecture](docs/IMPLEMENTATION_PLAN.md)
- [Dual-Arch Image Layout & DPS Binding](docs/IMAGE_LAYOUT.md)
- [Building & Verifying Boot Media](docs/BUILD.md)
- [Inspecting Media & Target Disk Images](docs/INSPECT.md)
- [Safety Research & Capability Matrix](docs/SAFETY.md)
- [Signed Releases, Compatibility & A/B Updates](docs/RELEASES.md)
- [Manual Hardware Flashing Guide](docs/FLASHING.md)
- [Apple Silicon Boundary (`sbm-as` delegation)](docs/apple-silicon.md)
- [Integrated Media Lab Verification Evidence](docs/evidence/2026-11-26-integrated-media-lab.md)
- [Milestone Handoff](HANDOFF.md)

## Canonical Coordination & Contracts

- Central coordination & roadmap: [`smart-boot-menu/sbm`](https://github.com/smart-boot-menu/sbm)
- Normative specifications & ADRs: [`smart-boot-menu/docs`](https://github.com/smart-boot-menu/docs)
- Primary-source technical research: [`smart-boot-menu/research`](https://github.com/smart-boot-menu/research)
- Shared Rust types & JSON Schemas: [`smart-boot-menu/sbm-common`](https://github.com/smart-boot-menu/sbm-common)
- Agent guide: [AGENTS.md](AGENTS.md)

## License

Original code and documentation in this repository are dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), subject to third-party licensing requirements for bundled external components.
