# Cross-Platform SBM Installer, Updater & Media Creator (`install`)

Cross-platform Rust workspace (`sbm-install`) for building reproducible architecture-specific (`x86_64` and generic `aarch64`, plus optional experimental `dualarch`) Smart Boot Menu boot media, emitting complete `release-manifest.v1.json` and `build-receipt.json` provenance, inspecting target disk images read-only, planning and executing image-file-only installs/uninstalls, and signing/verifying development TUF releases with A/B recovery slot updates.

> **Status (SBM 0.0.1 release baseline):** Architecture-specific media assembly (`x86_64`, `aarch64`, optional experimental `dualarch`), ADR-012 `offline-full` distribution profile preset, complete `release-manifest.v1.json` (schema `1.1`) + `build-receipt.json` provenance, image-file-only installer/A/B update engine, and development TUF tooling are implemented and verified. This development branch adds an **experimental guided internal-drive installer in Recovery Linux**. The HP Pavilion has passed read-only NVMe install previews, but physical application, uninstall/rollback, and booting without the USB have not been qualified. The internal installer, host UEFI NVRAM changes, `SBM Manager` (`install#3`), production offline TUF signing, production Secure Boot signing, and native Apple Silicon installation are not part of the qualified 0.0.1 release.

## Workspace Crates

- [`crates/sbm-media`](crates/sbm-media): Single architecture-aware GPT + FAT32 ESP assembler & verifier (`x86_64`, `aarch64`, optional experimental `dualarch`), ADR-012 profile presets, dm-verity recomputation, PE/UKI/SBAT inspection, lockfile & mkosi package provenance verification, complete `release-manifest.v1.json` (schema `1.1`) & `build-receipt.json` emission, synthetic fixture builder.
- [`crates/sbm-plan`](crates/sbm-plan): Strictly read-only target discovery, stable disk identity, existing-ESP bootloader/encryption inspection, `release-manifest.v1.json` embedded artifact cross-checks, install/uninstall planning, safety gates, and backup manifests (verified write-free by [`tests/read_only.rs`](crates/sbm-plan/tests/read_only.rs)).
- [`crates/sbm-live`](crates/sbm-live): Linux-only Recovery Linux adapter for read-only disk inspection, optimistic identity/GPT revalidation, reviewed internal installation and maintenance plans, binary GPT backups, EFI/NVRAM changes, and full-image OTA. It is not run by the macOS Manager.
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

## Full Recovery Linux LAN updates

An OTA-enabled x86_64 Recovery Linux USB can stage a complete verified `.raw` image. Staging needs unallocated GPT space for a second ESP and recovery pair, plus enough free RAM to verify the upload. The original boot files and partitions remain available.

```sh
sbm-manager-cli ota stage-full path/to/sbm-uefi-x86_64.raw
sbm-manager-cli ota full trial <image-sha256> --reboot
sbm-manager-cli ota status
sbm-manager-cli ota full activate <image-sha256>
```

Use the SHA-256 returned by staging. The trial uses firmware `BootNext`, which leaves the prior boot order in effect for subsequent boots until activation. Activate from the trial Recovery Linux session. To return to the previous USB boot entry after activation, run `sbm-manager-cli ota full rollback <image-sha256> --reboot`. For a host with BitLocker, use `--bitlocker-key-ready` after confirming access to the recovery key. Both builds need full OTA support. Transferred artifacts are verified against the upload digest, media inventory, and verity tree.

### Internal installation from a staged image

An operator with root access to Recovery Linux can stage an x86_64 raw image in a root-only `/run/sbm/install-source` directory. Copy the image as `image.raw` and put its trusted SHA-256 in `image.raw.sha256`, using the filename `image.raw` on the checksum line. The installer verifies the whole image and uses it for the next preview. This works when an older UEFI-only update left the USB loader out of sync with the media inventory.

The Recovery Linux GUI can use the verified boot USB or this staged image for a preview. Choose the free extent and whether new partitions should be placed at its start or end; choose an eligible existing ESP or request a dedicated one. The before-and-after map includes each partition and detected filesystem. Confirm the exact reviewed plan in Recovery Linux to install. The staged source lives in RAM until reboot, so leave the Recovery Linux session running through confirmation.

Placing new partitions at the start of a disk may require moving or resizing an existing filesystem. The guided **Prepare space** action can shrink supported partitions to create free space after them; it requires its own review and confirmation and can take a long time. The installer does not silently move a partition's start. Keep the laptop on power and make a current backup before any resize.

### Persistent SSH identity

Enable remote access and provision Wi-Fi in SBM Manager when flashing. Use a distinct pairing hostname for each device and keep that hostname for later reflashes. The manager saves a per-pairing ED25519 host key beside its local pairing registry and restores it when it flashes the same pairing again. Keep the registry and its `ssh-host-keys` directory together when moving to another computer. A missing backup for an existing persistent pairing stops the manager before it erases the USB.

Full SSD installs inherit the recovery USB’s Wi-Fi and remote access settings. The installer copies a provisioned host key or generates one for an SSH-enabled legacy USB. Full USB OTA preserves all three files. Recovery Linux reuses a provisioned host key on boot and leaves SSH disabled if the required key cannot be loaded. Some older media generate a temporary key on each boot and need a one-time pairing change when adopting a provisioned identity.

The private host key is stored on the boot medium’s EFI partition so SSH can start unattended. Recovery Linux mounts that partition for root access. Physical access to the medium exposes the key, so use a unique pairing per device and replace the pairing if the medium is lost. The Mac’s SSH login private key stays on the Mac.
