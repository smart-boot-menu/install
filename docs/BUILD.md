# Building & Verifying Boot Media (`BUILD.md`)

All build and verification commands operate strictly on regular files inside `build/` (gitignored). No root privileges, loop mounts, `hdiutil`, or block-device access are required.

## Prerequisites

- Rust toolchain (`rust-version = "1.88"`, edition `2024`, `cargo`)
- Local checkouts or pre-built inputs from `smart-boot-menu/sbm-uefi` and `smart-boot-menu/sbm-core` (for real media) or `sbm-install media fixture-core` (for fast fixture media)
- Optional: `qemu-img` and sibling `../sbm-lab` for VM boot verification

## Quick Verification of the Workspace

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Option A: Building the Fixture Dual-Arch Image (Fast, Self-Contained)

The fixture pipeline uses real committed `sbm-uefi` binaries paired with small dm-verity-verified synthetic `sbm-core` disks (~60 MiB total image). It is ideal for rapid iteration and CI determinism checks.

```bash
# 1. Stage pinned inputs into build/inputs/
./scripts/fetch-inputs.sh

# 2. Build build/out/fixture/sbm-0.0.1-uefi-dualarch-fixture.raw (+ .zst, .sha256, release-manifest.json, build-receipt.json)
./scripts/build-media.sh media/0.0.1-fixture.lock.toml build/out/fixture

# 3. Verify determinism (builds twice into separate directories and compares every output SHA-256)
./scripts/check-reproducible.sh media/0.0.1-fixture.lock.toml
```

## Option B: Building the Real Integrated Dual-Arch Image (`0.0.1`)

The real integrated candidate combines committed `sbm-uefi` (`562b2276`) with real Fedora 45 mkosi-built `sbm-core` images (`x86_64` and `aarch64`):

```bash
# Stage real inputs matching media/0.0.1.lock.toml into build/inputs-0.0.1/
mkdir -p build/inputs-0.0.1
git -C ../sbm-uefi show 562b2276c1e862acf31915eff13cf21ece7a53f2:artifacts/sbm-x86_64.efi > build/inputs-0.0.1/sbm-uefi-x86_64.efi
git -C ../sbm-uefi show 562b2276c1e862acf31915eff13cf21ece7a53f2:artifacts/sbm-aarch64.efi > build/inputs-0.0.1/sbm-uefi-aarch64.efi
cp ../sbm-core/build/images/sbm-core-x86-64.raw build/inputs-0.0.1/sbm-core-x86-64.raw
cp ../sbm-core/build/images/sbm-core-arm64.raw build/inputs-0.0.1/sbm-core-arm64.raw

# Pre-check each sbm-core image (GPT + UKI PE + roothash + full dm-verity tree)
cargo run --release --bin sbm-install -- media check-core --arch x86_64 build/inputs-0.0.1/sbm-core-x86-64.raw
cargo run --release --bin sbm-install -- media check-core --arch aarch64 build/inputs-0.0.1/sbm-core-arm64.raw

# Assemble and verify dual-arch image + zstd archive + SHA-256 sidecars + manifests
./scripts/build-media.sh media/0.0.1.lock.toml build/out/release

# Or invoke the CLI directly:
cargo run --release --bin sbm-install -- media build \
  --lock media/0.0.1.lock.toml \
  --out-dir build/out/release \
  --git-commit "$(git rev-parse HEAD)" \
  --zstd-level 9

# Independently verify the assembled image
cargo run --release --bin sbm-install -- media verify \
  build/out/release/sbm-0.0.1-uefi-dualarch.raw \
  --sidecar build/out/release/sbm-0.0.1-uefi-dualarch.raw.sha256 \
  --release-manifest build/out/release/release-manifest.json \
  --expect release
```

> **Note on `sbm-core` provenance:** The real `0.0.1` candidate images referenced by [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml) were built from `sbm-core` commit `0a49e45211` plus local workspace adjustments to `sbm-toram.sh` and mkosi build scripts. Their exact input SHA-256 digests are pinned in the lockfile so `media check-lock` and `media build` fail closed if any input drifts.

## Boot-Testing in `sbm-lab` (QCOW2 Overlay Only)

Never pass the raw `.raw` image directly to QEMU as a writable disk. Always create a disposable QCOW2 copy-on-write overlay backed by the raw image and check the raw image SHA-256 before and after:

```bash
RAW=build/out/release/sbm-0.0.1-uefi-dualarch.raw
mkdir -p build/lab-release
shasum -a 256 "$RAW" > build/lab-release/before.sha256

# aarch64 (HVF-accelerated on Apple Silicon)
qemu-img create -f qcow2 -F raw -b "$(pwd)/$RAW" build/lab-release/aarch64.qcow2
SBM_LAB_ROOT="$(pwd)/../sbm-lab" ../sbm-lab/target/release/sbm-lab run sbm-uefi-aarch64 \
  --no-probe --disk "$(pwd)/build/lab-release/aarch64.qcow2" \
  --memory 1024 --timeout 120 --key c --keep --json > build/lab-release/aarch64-run.json

# x86_64 (TCG emulated on Apple Silicon; sbm-lab enforces a 720s minimum effective timeout for cross-arch TCG on aarch64 hosts)
qemu-img create -f qcow2 -F raw -b "$(pwd)/$RAW" build/lab-release/x86_64.qcow2
SBM_LAB_ROOT="$(pwd)/../sbm-lab" ../sbm-lab/target/release/sbm-lab run sbm-uefi-x86_64 \
  --no-probe --disk "$(pwd)/build/lab-release/x86_64.qcow2" \
  --memory 1024 --timeout 90 --key c --keep --json > build/lab-release/x86_64-run.json

shasum -a 256 -c build/lab-release/before.sha256
```

## Outputs Emitted by `media build`

| File | Description |
|---|---|
| `sbm-<ver>-uefi-dualarch*.raw` | Uncompressed deterministic GPT disk image |
| `sbm-<ver>-uefi-dualarch*.raw.sha256` | Standard `sha256sum` sidecar |
| `sbm-<ver>-uefi-dualarch*.raw.zst` | Deterministic Zstd-compressed image (when `--no-compress` is not set) |
| `sbm-<ver>-uefi-dualarch*.raw.zst.sha256` | Standard `sha256sum` sidecar |
| `release-manifest.json` | Spec 07 `ReleaseManifest` schema `1.1` listing media sizes, digests, and architectures |
| `build-receipt.json` | Full provenance receipt (component digests, LBA map, ESP file table, verification checks) |
