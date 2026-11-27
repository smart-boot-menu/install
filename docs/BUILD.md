# Building & Verifying Boot Media (`BUILD.md`)

All build and verification commands operate strictly on regular files inside `build/` (gitignored). No root privileges, loop mounts, `hdiutil`, or block-device access are required.

Per ADR-009 and ADR-012, **architecture-specific media (`x86_64` and `aarch64`)** are the primary recommended release artifacts, and **`offline-full`** is the supported 0.0.1 distribution profile. The universal `dualarch` image remains supported as an optional experimental target.

## Prerequisites

- Rust toolchain (`rust-version = "1.88"`, edition `2024`, `cargo`; `cargo-nextest` recommended for fast parallel test execution)
- Local checkouts or pre-built inputs from `smart-boot-menu/sbm-uefi` and `smart-boot-menu/sbm-core` (for real media) or `sbm-install media fixture-core` (for fast fixture media)
- Optional: `qemu-img` and sibling `../sbm-lab` for VM boot verification

## Quick Verification of the Workspace

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace   # or: cargo test --workspace
```

Inspect supported ADR-012 profiles and media targets:

```bash
cargo run -q --bin sbm-install -- media profiles
cargo run -q --bin sbm-install -- media profiles --json
```

## Fast Local Development Workflow (Native Arch, Uncompressed)

By default, `scripts/build-media.sh` and `scripts/check-reproducible.sh` build for `--arch native` (your host CPU: `aarch64` on Apple Silicon, `x86_64` on Intel/AMD) and `--profile offline-full`. Pass `--no-compress` (or `SBM_COMPRESS=0`) during local iteration to skip single-threaded zstd compression:

```bash
# Fast native-arch uncompressed assembly & verification from existing inputs
./scripts/build-media.sh --arch native --no-compress media/0.0.1.lock.toml build/out/dev

# Fast native-arch reproducibility check (hashes both runs, prunes large raw images automatically,
# writes compact report to build/repro/repro-report.json)
./scripts/check-reproducible.sh --arch native --no-compress media/0.0.1.lock.toml
```

## Building Fixture Media (Self-Contained)

```bash
# 1. Stage pinned fixture inputs into build/inputs/
./scripts/fetch-inputs.sh

# 2. Build native-arch fixture medium (or pass --arch x86_64 / aarch64 / dualarch)
./scripts/build-media.sh --arch native --no-compress media/0.0.1-fixture.lock.toml build/out/fixture

# 3. Verify bit-for-bit reproducibility (prunes duplicate images automatically)
./scripts/check-reproducible.sh --arch native --no-compress media/0.0.1-fixture.lock.toml
```

## Building Final Release Media (`x86_64`, `aarch64`, and Optional Experimental `dualarch`)

### 1. Stage Immutable Inputs & Pin Provenance

When Agent 15's final `sbm-uefi` commit lands, extract the committed EFI binaries from `../sbm-uefi`, reuse the existing verified `sbm-core` images and mkosi `.manifest` provenance files, and update the `sha256` and `revision` fields in [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml):

```bash
UEFI_REV="<AGENT_15_FINAL_COMMIT>"
mkdir -p build/inputs-0.0.1

# Extract committed sbm-uefi release binaries (never uncommitted build/ outputs)
git -C ../sbm-uefi show "${UEFI_REV}:artifacts/sbm-x86_64.efi"  > build/inputs-0.0.1/sbm-uefi-x86_64.efi
git -C ../sbm-uefi show "${UEFI_REV}:artifacts/sbm-aarch64.efi" > build/inputs-0.0.1/sbm-uefi-aarch64.efi

# Reuse existing immutable sbm-core images + mkosi package provenance manifests (do NOT rebuild Linux)
cp ../sbm-core/build/images/sbm-core-x86-64.raw      build/inputs-0.0.1/
cp ../sbm-core/build/images/sbm-core-x86-64.manifest build/inputs-0.0.1/
cp ../sbm-core/build/images/sbm-core-arm64.raw       build/inputs-0.0.1/
cp ../sbm-core/build/images/sbm-core-arm64.manifest  build/inputs-0.0.1/

# Print digests to update [menu.x86_64] and [menu.aarch64] in media/0.0.1.lock.toml
shasum -a 256 build/inputs-0.0.1/sbm-uefi-*.efi
```

### 2. Assemble & Verify Each Primary Architecture Independently

```bash
# Primary recommended x86_64 release media (raw + zst-9 + sidecars + release-manifest.v1.json + build-receipt.json)
./scripts/build-media.sh --arch x86_64 --profile offline-full \
  media/0.0.1.lock.toml build/out/0.0.1-x86_64

# Primary recommended generic aarch64 release media
./scripts/build-media.sh --arch aarch64 --profile offline-full \
  media/0.0.1.lock.toml build/out/0.0.1-aarch64

# Verify determinism for each release architecture (writes build/repro/repro-report.json, prunes duplicate images)
./scripts/check-reproducible.sh --arch x86_64  media/0.0.1.lock.toml
./scripts/check-reproducible.sh --arch aarch64 media/0.0.1.lock.toml

# Optional experimental universal dual-arch media (non-gating per ADR-009)
./scripts/build-media.sh --arch dualarch --profile offline-full \
  media/0.0.1.lock.toml build/out/0.0.1-dualarch
```

### 3. Direct CLI Invocation (Fine-Grained Control)

```bash
BIN=./target/release/sbm-install

# Check only one architecture's pinned inputs + companion mkosi manifests
"$BIN" media check-lock --lock media/0.0.1.lock.toml --arch aarch64

# Assemble one architecture explicitly
"$BIN" media build \
  --lock media/0.0.1.lock.toml \
  --arch aarch64 \
  --profile offline-full \
  --out-dir build/out/0.0.1-aarch64 \
  --git-commit "$(git rev-parse HEAD)" \
  --zstd-level 9

# Independently verify image, sidecar, architecture match, and complete release-manifest.v1.json
"$BIN" media verify \
  build/out/0.0.1-aarch64/sbm-0.0.1-uefi-aarch64.raw \
  --arch aarch64 \
  --expect release \
  --sidecar build/out/0.0.1-aarch64/sbm-0.0.1-uefi-aarch64.raw.sha256 \
  --release-manifest build/out/0.0.1-aarch64/release-manifest.v1.json
```

## Agent 13 Qualification Commands (`sbm-lab` QCOW2 Overlays Only)

Never pass a `.raw` release image directly to QEMU as a writable disk. Create a disposable QCOW2 overlay per qualification run and verify the backing `.raw` digest remains unchanged:

```bash
# Generic aarch64 qualification (HVF on Apple Silicon)
RAW_AA64="$(pwd)/build/out/0.0.1-aarch64/sbm-0.0.1-uefi-aarch64.raw"
mkdir -p build/qual-0.0.1
shasum -a 256 "$RAW_AA64" > build/qual-0.0.1/aarch64.before.sha256
qemu-img create -f qcow2 -F raw -b "$RAW_AA64" build/qual-0.0.1/aarch64.qcow2
SBM_LAB_ROOT="$(pwd)/../sbm-lab" ../sbm-lab/target/release/sbm-lab \
  test --tier integration --image "$(pwd)/build/qual-0.0.1/aarch64.qcow2" --arch aarch64
shasum -a 256 -c build/qual-0.0.1/aarch64.before.sha256

# x86_64 qualification (TCG on Apple Silicon or KVM on x86_64 Linux)
RAW_X64="$(pwd)/build/out/0.0.1-x86_64/sbm-0.0.1-uefi-x86_64.raw"
shasum -a 256 "$RAW_X64" > build/qual-0.0.1/x86_64.before.sha256
qemu-img create -f qcow2 -F raw -b "$RAW_X64" build/qual-0.0.1/x86_64.qcow2
SBM_LAB_ROOT="$(pwd)/../sbm-lab" ../sbm-lab/target/release/sbm-lab \
  test --tier integration --image "$(pwd)/build/qual-0.0.1/x86_64.qcow2" --arch x86_64
shasum -a 256 -c build/qual-0.0.1/x86_64.before.sha256
```

## Outputs Emitted by `media build`

| File | Description |
|---|---|
| `sbm-<ver>-uefi-<arch>*.raw` | Uncompressed deterministic GPT disk image (`<arch>` is `x86_64`, `aarch64`, or experimental `dualarch`) |
| `sbm-<ver>-uefi-<arch>*.raw.sha256` | Standard `sha256sum` sidecar |
| `sbm-<ver>-uefi-<arch>*.raw.zst` | Deterministic Zstd-compressed image (when `--no-compress` is not set) |
| `sbm-<ver>-uefi-<arch>*.raw.zst.sha256` | Standard `sha256sum` sidecar |
| `release-manifest.v1.json` | Complete Spec 07 `ReleaseManifest` schema `1.1` with populated `artifacts` (`sbm-uefi`, `sbm-core-uki`, sizes, SHA-256, `sbat_generation`) and architecture-specific `media` records |
| `build-receipt.json` | Complete provenance receipt (toolchain `rustc`/`target`/`zstd`, ADR-012 profile, target, experimental flag, trust boundary disclosure, SBAT entries, PE Authenticode inspection, verified mkosi package provenance, GPT/PARTUUID/verity map, ESP file digests, exact build/verify commands) |
