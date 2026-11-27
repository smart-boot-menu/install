# Cross-Platform SBM Installer, Updater & Media Creator (`install`)

Cross-platform Rust workspace (`sbm-install`) for building reproducible architecture-specific (`x86_64` and generic `aarch64`, plus optional experimental `dualarch`) Smart Boot Menu boot media, emitting complete `release-manifest.v1.json` and `build-receipt.json` provenance, inspecting target disk images read-only, planning and executing image-file-only installs/uninstalls, and signing/verifying development TUF releases with A/B recovery slot updates.

> **Status (SBM 0.0.1 Milestone):** Architecture-specific media assembly (`x86_64`, `aarch64`, optional experimental `dualarch`), ADR-012 `offline-full` distribution profile preset, complete `release-manifest.v1.json` (schema `1.1`) + `build-receipt.json` provenance, image-file-only installer/A/B update engine, and development TUF tooling are implemented and verified. **Physical block-device writes, internal SSD installation (`install#2`), `SBM Manager` (`install#3`), host UEFI NVRAM mutations, production offline TUF signing, production Secure Boot signing, and native Apple Silicon installation are intentionally blocked/deferred** in 0.0.1.

## Workspace Crates

- [`crates/sbm-media`](crates/sbm-media): Single architecture-aware GPT + FAT32 ESP assembler & verifier (`x86_64`, `aarch64`, optional experimental `dualarch`), ADR-012 profile presets, dm-verity recomputation, PE/UKI/SBAT inspection, lockfile & mkosi package provenance verification, complete `release-manifest.v1.json` (schema `1.1`) & `build-receipt.json` emission, synthetic fixture builder.
- [`crates/sbm-plan`](crates/sbm-plan): Strictly read-only target discovery, stable disk identity, existing-ESP bootloader/encryption inspection, `release-manifest.v1.json` embedded artifact cross-checks, install/uninstall planning, safety gates, and backup manifests (verified write-free by [`tests/read_only.rs`](crates/sbm-plan/tests/read_only.rs)).
- [`crates/sbm-exec`](crates/sbm-exec): Strictly separated image-file-only executor with pre-write MBR/GPT/ESP backup, fsynced JSONL operation log, dm-verity post-verification, fault/crash injection, automatic rollback, and backup restore.
- [`crates/sbm-release`](crates/sbm-release): Development-key TUF v1.0.33 signing & verification (`tough`) with strict dev-vs-prod key separation, Spec 07 compatibility checks (SBAT floor, architecture coverage), and A/B recovery slot update & rollback on ordinary disk image files.
- [`crates/sbm-install`](crates/sbm-install): Unified CLI (`media`, `disk`, `plan`, `exec`, `release`, `update`).

## Quick Start

```bash
# Run formatting, clippy (-D warnings), and all unit + integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace   # or: cargo test --workspace

# Inspect supported ADR-012 distribution profiles and media targets
cargo run -q --bin sbm-install -- media profiles

# Assemble native-arch uncompressed medium for fast local dev, then check reproducibility
./scripts/build-media.sh --arch native --no-compress media/0.0.1.lock.toml build/out/dev
./scripts/check-reproducible.sh --arch native --no-compress media/0.0.1.lock.toml

# Assemble full compressed release media for primary architectures (x86_64, aarch64)
./scripts/build-media.sh --arch x86_64  media/0.0.1.lock.toml build/out/0.0.1-x86_64
./scripts/build-media.sh --arch aarch64 media/0.0.1.lock.toml build/out/0.0.1-aarch64
```

## Documentation

- [Implementation Plan, Crate Architecture & ADR-010 Build-vs-Reuse](docs/IMPLEMENTATION_PLAN.md)
- [Boot Media Layout & DPS Binding](docs/IMAGE_LAYOUT.md)
- [Building, Verifying & Qualifying Boot Media](docs/BUILD.md)
- [Inspecting Media & Target Disk Images](docs/INSPECT.md)
- [Safety Research & Capability Matrix](docs/SAFETY.md)
- [Signed Releases, Compatibility & A/B Updates](docs/RELEASES.md)
- [Manual Hardware Flashing Guide](docs/FLASHING.md)
- [Apple Silicon Boundary (`sbm-as` delegation)](docs/apple-silicon.md)
- [Integrated Media Lab Verification Evidence](docs/evidence/2026-11-26-integrated-media-lab.md)
- [Milestone Handoff & Agent 13 Qualification Commands](HANDOFF.md)

## Canonical Coordination & Contracts

- Central coordination & roadmap: [`smart-boot-menu/sbm`](https://github.com/smart-boot-menu/sbm)
- Normative specifications & ADRs: [`smart-boot-menu/docs`](https://github.com/smart-boot-menu/docs)
- Primary-source technical research: [`smart-boot-menu/research`](https://github.com/smart-boot-menu/research)
- Shared Rust types & JSON Schemas: [`smart-boot-menu/sbm-common`](https://github.com/smart-boot-menu/sbm-common)
- Agent guide: [AGENTS.md](AGENTS.md)

## License

Original code and documentation in this repository are dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), subject to third-party licensing requirements for bundled external components.
