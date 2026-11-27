# Agent 07 Handoff — `smart-boot-menu/install`

**Date:** 2026-11-27  
**Owner Role:** Agent 07 — Architecture-Specific SBM Release Media & Artifact Integrity (`smart-boot-menu/install`)  
**Workspace Verification:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` & `cargo test --workspace` (**76 / 76 passed**), `cargo check --manifest-path ../sbm-lab/Cargo.toml` (**clean**).

## Completed Deliverables

### 1. Architecture-Specific Media Assembly (ADR-009 Amendment & Spec 03 §9)
- One architecture-aware assembler in [`crates/sbm-media`](crates/sbm-media) supporting:
  - **`x86_64`** (primary recommended): 3 GPT partitions (`esp` 256 MiB FAT32 + `root-x86-64` + `root-x86-64-verity`), architecture-isolated ESP (`BOOTX64.EFI` + `sbm-core-x86_64.efi` only).
  - **`aarch64`** (primary recommended): 3 GPT partitions (`esp` 256 MiB FAT32 + `root-arm64` + `root-arm64-verity`), architecture-isolated ESP (`BOOTAA64.EFI` + `sbm-core-aarch64.efi` only).
  - **`dualarch`** (optional experimental, non-gating): 5 GPT partitions (`esp` 512 MiB FAT32 + both arches' root/verity) with explicit experimental warnings in `media.json`, `build-receipt.json`, and CLI output.
- **FAT32 & ESP right-sizing:** Single-arch ESPs use 256 MiB with deterministic 2 KiB clusters (`~130,000` clusters, strictly compliant with Microsoft FATGEN103's `>= 65,525`-cluster FAT32 threshold), saving **256 MiB** per single-arch image while leaving **~178–184 MiB free** (~3x Spec 03's 64 MiB floor, enough headroom for a second A/B recovery UKI). 1 MiB GPT alignment (`< 2 MiB` overhead) and full dm-verity/DPS PARTUUID safeguards are preserved.
- Both single-arch and multi-arch lockfiles are supported; `media check-lock`, `media build`, and `media verify` fail closed on missing architectures, mismatched `--arch`, or foreign-architecture EFI binaries.

### 2. Complete Release Metadata & Provenance (Spec 07 & ADR-011)
- Canonical **`release-manifest.v1.json`** (schema `1.1`) emitted and validated via `validate_release_manifest`:
  - Populated `artifacts` (`sbm-uefi` + `sbm-core-uki`) with exact `size_bytes`, `sha256`, `arch`, `platform`, `sbat_generation`, and optional `signature_bundle_url`.
  - Architecture-specific `media` records (`.raw` and `.raw.zst` when compressed).
  - Immutable `git_commit`, `published_at_unix` (`source_date_epoch`), and `minimum_protocol_major`/`minor`.
- Complete **`build-receipt.json`**:
  - Compile-time toolchain provenance (`rustc_version`, `build_target`, `zstd_library`, `zstd_level`, `compressed`).
  - Verified companion mkosi package provenance (`package_manifest` JSON + optional `package_licenses` TSV pinned by SHA-256: Fedora 45, 501 packages on `x86_64`, 497 packages on `aarch64`).
  - Full parsed `.sbat` rows for both `sbm-uefi` and `sbm-core` UKIs.
  - Honest PE Authenticode inspection (`unsigned` vs. `unverified-signature-present`; `production_secure_boot_claimed: false` always) and explicit `trust_boundary` disclosure (`unsigned-local-assembly`, `production_tuf_signed: false`, `secure_boot_production_claimed: false`).
  - Exact reproducible `build` and `verify` commands with zero host filesystem path leaks.
- `sbm-plan::verify_media`, `sbm-install media verify`, and `sbm-release::publish_dev_tuf` / `check_manifest_compat` all enforce complete `release-manifest.v1.json` validation, embedded EFI artifact digest matching, architecture coverage, fail-closed `--min-sbat-generation`, and strict dev-vs-prod TUF key separation.

### 3. Modular Distribution Profiles (ADR-012)
- Declarative profile presets in [`crates/sbm-media/src/profile.rs`](crates/sbm-media/src/profile.rs) and `sbm-install media profiles [--json]`:
  - `offline-full` — **supported in 0.0.1**.
  - `efi-only`, `net-ondemand`, `cached-usb`, `cached-ssd`, `ram-only`, `modular-custom` — **recognized presets, explicitly deferred beyond 0.0.1** (fail closed without partial outputs; no premature network bootstrap, `systemd-sysext` lifecycle, or desktop app code).

### 4. Measured Real-Artifact Sizes (`media/0.0.1.lock.toml`, Fedora 45 Core `50316131`, UEFI `653012f`)

| Target | Profile | Status | Partitions | ESP (FAT32) | ESP Free | `.raw` Size | `.raw.zst` (zstd-9) |
|---|---|---|---|---|---|---|---|
| `x86_64` | `offline-full` | **Primary recommended** | 3 | 256 MiB | 177.59 MiB | 1,120,927,744 B (1,069.0 MiB / 1.04 GiB) | 896,029,856 B (854.52 MiB) |
| `aarch64` | `offline-full` | **Primary recommended** | 3 | 256 MiB | 183.71 MiB | 1,097,859,072 B (1,047.0 MiB / 1.02 GiB) | 860,400,574 B (820.54 MiB) |
| `dualarch` | `offline-full` | Optional experimental | 5 | 512 MiB | 362.30 MiB | 2,216,689,664 B (2,114.0 MiB / 2.06 GiB) | 1,756,299,198 B (1,674.94 MiB) |

Native `aarch64` reproducibility verified via `./scripts/check-reproducible.sh --arch aarch64 --no-compress media/0.0.1.lock.toml`: all 4 outputs byte-identical (`build/repro/repro-report.json`), duplicate raw images pruned automatically.

## Handoff Commands for Agent 13 (Once Agent 15 Lands Final `sbm-uefi`)

Do **not** conduct final 0.0.1 full-system qualification on the obsolete `653012f` UEFI binaries. Once Agent 15 (`sbm-uefi#1`) commits final `artifacts/sbm-{x86_64,aarch64}.efi`:

```bash
cd ~/gh/smart-boot-menu/install

# 1. Stage Agent 15's final committed UEFI binaries (reuse immutable sbm-core images + manifests)
UEFI_REV="<AGENT_15_FINAL_COMMIT>"
git -C ../sbm-uefi show "${UEFI_REV}:artifacts/sbm-x86_64.efi"  > build/inputs-0.0.1/sbm-uefi-x86_64.efi
git -C ../sbm-uefi show "${UEFI_REV}:artifacts/sbm-aarch64.efi" > build/inputs-0.0.1/sbm-uefi-aarch64.efi
shasum -a 256 build/inputs-0.0.1/sbm-uefi-*.efi
# Update [menu.x86_64] and [menu.aarch64] sha256 + revision in media/0.0.1.lock.toml and commit.

# 2. Assemble & independently verify both primary release architectures
./scripts/build-media.sh --arch x86_64  --profile offline-full media/0.0.1.lock.toml build/out/0.0.1-x86_64
./scripts/build-media.sh --arch aarch64 --profile offline-full media/0.0.1.lock.toml build/out/0.0.1-aarch64

# 3. Verify bit-for-bit reproducibility (prunes duplicate images, writes build/repro/repro-report.json)
./scripts/check-reproducible.sh --arch aarch64 media/0.0.1.lock.toml
./scripts/check-reproducible.sh --arch x86_64  media/0.0.1.lock.toml

# 4. Qualify each architecture independently in sbm-lab using disposable QCOW2 overlays
mkdir -p build/qual-0.0.1
qemu-img create -f qcow2 -F raw -b "$(pwd)/build/out/0.0.1-aarch64/sbm-0.0.1-uefi-aarch64.raw" build/qual-0.0.1/aarch64.qcow2
SBM_LAB_ROOT="$(pwd)/../sbm-lab" ../sbm-lab/target/release/sbm-lab test --tier integration --image "$(pwd)/build/qual-0.0.1/aarch64.qcow2" --arch aarch64

qemu-img create -f qcow2 -F raw -b "$(pwd)/build/out/0.0.1-x86_64/sbm-0.0.1-uefi-x86_64.raw" build/qual-0.0.1/x86_64.qcow2
SBM_LAB_ROOT="$(pwd)/../sbm-lab" ../sbm-lab/target/release/sbm-lab test --tier integration --image "$(pwd)/build/qual-0.0.1/x86_64.qcow2" --arch x86_64
```

## Remaining Dependencies & Unresolved Release Blockers

1. **Agent 15 (`smart-boot-menu/sbm-uefi#1` — OPEN):** Final `sbm-uefi` binaries (`x86_64` and `aarch64`) with corrected UEFI performance, security, and handoff behavior have not yet landed; `media/0.0.1.lock.toml` still pins `653012f` until Agent 15 merges.
2. **Agent 13 final qualification (`sbm-lab`):** Must run on the rebuilt `x86_64` and `aarch64` media once Agent 15's UEFI binaries are pinned in `media/0.0.1.lock.toml`.
3. **Production release trust (deferred per `RELEASE_GATES.md` / Spec 07):** Production offline threshold TUF root ceremony and production Secure Boot `shim`/PE signing have not been held; `0.0.1` binaries remain unsigned for Secure Boot (`secure_boot_production_claimed: false`).
4. **Physical hardware verification:** USB boot on physical `x86_64` and generic `aarch64` UEFI hardware remains unverified (QEMU/OVMF only so far).
5. **Out-of-scope future milestones (explicitly NOT started here):** Physical internal SSD installer (`install#2`, 0.0.2), `SBM Manager` desktop provisioning app (`install#3`, 0.0.3), and native Apple Silicon installation (`sbm-as`).
