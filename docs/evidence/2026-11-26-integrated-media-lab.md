# Integrated Dual-Arch Media Verification Evidence (2026-11-26)

> **Scope & Honesty Notice:** Every `sbm-lab` run recorded below is an **`N = 1` functional verification run** under QEMU/OVMF (`hvf` hardware virtualization for `aarch64`, `tcg` cross-architecture emulation for `x86_64`) on an Apple Silicon host. **These are NOT performance benchmarks and NOT physical-hardware measurements.** Physical laptop testing remains unverified in this milestone.

## 1. Host & Tooling Provenance

- **Repository:** `smart-boot-menu/install` (commits `83b47c1`, `3037bbc`, `2497497`)
- **`sbm-common` pin:** `57e9b3d4858ed89247cffd6cfe79039d9c1526ef`
- **QEMU:** `/opt/homebrew/bin/qemu-system-{aarch64,x86_64}` (11.1.3) with EDK2 `edk2-stable202408-prebuilt.qemu.org`
- **Harness:** `smart-boot-menu/sbm-lab` (`target/release/sbm-lab`)
- **Safety guarantee:** Every VM run attached a disposable QCOW2 copy-on-write overlay backed by the read-only `.raw` image; the `.raw` SHA-256 was verified identical before and after every run; zero physical disks were passed through.

## 2. Reproducibility Verification (Fixture Dual-Arch Image)

Command: `./scripts/check-reproducible.sh media/0.0.1-fixture.lock.toml`

Two independent builds into separate fresh directories produced byte-identical outputs across every emitted file:

| Output File | SHA-256 (Run A == Run B) |
|---|---|
| `sbm-0.0.1-uefi-dualarch-fixture.raw` | `c0165f1c738f3324076a4a45843f6d262aa27497aa8b5288d322edf6f267cd00` |
| `sbm-0.0.1-uefi-dualarch-fixture.raw.sha256` | `1ed78edcab327d4a863c47a4f807c0259317a4da2c352593ad1a4414e82be8df` |
| `sbm-0.0.1-uefi-dualarch-fixture.raw.zst` | `7144bde6604ab7ba8f64597371920d758f6347709274eaa0556fb3fa364ccdba6` |
| `sbm-0.0.1-uefi-dualarch-fixture.raw.zst.sha256` | `87e095e0233a86331889118cf8ba3ee819eb3425531eef7170e3a661922b459f` |
| `release-manifest.json` | `20866ebaac9e47da9c4e67f3c1d43598e67b568467109902dbe5d8b80bfc9ec6` |
| `build-receipt.json` | `c8964014682b9f304de80509f48eec507eb45e77b5f6fd90534ea1b684f5f932` |

### Fixture Lab Runs (`sbm-0.0.1-uefi-dualarch-fixture.raw`)

| Arch | Profile / Accel | `sbm-lab` Run ID | Outcome | Observed Markers |
|---|---|---|---|---|
| `aarch64` | `sbm-uefi-aarch64` / `hvf` | `6b089d44-49130-42264fe97e76` | `success: true`, exit 0, `backing_hashes_unchanged: true` | `sbat ok`, `menu_ready`, `target SBM Core Slot A`, `key c`, `chainload SBM Core Slot A`, `fixture_started`, `chainload_returned status=SUCCESS` |
| `x86_64` | `sbm-uefi-x86_64` / `tcg` | `6b089a4b-46108-42264e13c401` | `success: true`, exit 0, `backing_hashes_unchanged: true` | `sbat ok`, `menu_ready`, `target SBM Core Slot A`, `key c`, `chainload SBM Core Slot A`, `fixture_started`, `chainload_returned status=SUCCESS` |

Captured screenshots:
- [`screenshots/aarch64-uefi-menu.png`](../../screenshots/aarch64-uefi-menu.png) — graphical `sbm-uefi` menu showing `SBM Core Slot A`
- [`screenshots/x86_64-uefi-splash.png`](../../screenshots/x86_64-uefi-splash.png) — `sbm-uefi` splash on `x86_64`

## 3. Real Integrated Dual-Arch Release Candidate (`sbm-0.0.1-uefi-dualarch.raw`)

### Pinned Inputs (`media/0.0.1.lock.toml`)

- **`sbm-uefi` (`562b2276c1e862acf31915eff13cf21ece7a53f2`):**
  - `x86_64`: `40f55d0f1c864d6c813e428b049b68b0f1332f037413e80243a31d3c4c4c06cb` (230,912 B)
  - `aarch64`: `4a371d288ba6f7490b163d6892b64e46edbf12479b0d5b93008eabae290991f7` (206,336 B)
- **Real `sbm-core` images (Fedora 45, mkosi, EROFS + dm-verity, built from `0a49e45211` + local workspace build-script/toram adjustments):**
  - `x86_64`: `9e7e3952d9dcd6a910b12afe8e06c85029cc4adadfc9faa3b29169244fd6f774` (1,386,627,584 B; UKI 80,908,632 B; roothash `78dd5cd1460f0450cd4c4a4f9a44f9756ed8011462a5069d4c8c59d4fcc6c9f9`)
  - `aarch64`: `a46f7c5a74df34066853323cc46378a90090c3680e1ffa15459f056dec34d6f5` (1,362,747,904 B; UKI 74,503,512 B; roothash `d762601a29aa95db6040fc4079f9cb23738a782dbd0528f53a7723d2213bfebb`)
  - Both images passed `sbm-install media check-core` (GPT + UKI PE + embedded `.cmdline` roothash + full dm-verity Merkle tree recomputation).

### Assembled Candidate Digests

- **`sbm-0.0.1-uefi-dualarch.raw`:** `c7ff8cc1551a107e4a1d7dbc58ef027468296f946ed22c26c3158ea9f2bee7f5` (2,215,641,088 B)
- **`sbm-0.0.1-uefi-dualarch.raw.zst`:** `2906358e66e939e75386bcf1c66c342ef9565798c156fe9a744eb6b31f1e214d` (1,754,487,243 B)
- Passed `sbm-install media verify` end-to-end (protective MBR, primary/backup GPT CRCs, 1 MiB alignment, FAT32 512 MiB ESP with 362 MiB free, `media.json`/`policy.json`/`manifest.json` schemas and digests, both arches' PE/UKI/roothash/PARTUUID/dm-verity trees).

### End-to-End Boot Runs on the Same Unchanged `.raw` Image

#### A. `aarch64` (`sbm-uefi-aarch64`, HVF, 4096 MiB)
- **`sbm-lab` Run ID:** `6b08a7bd-64238-422656625575`
- **Exit Status:** `0` (`success: true`, `duration_ms: 120493`, `backing_hashes_unchanged: true`, raw SHA-256 unchanged)
- **Observed Boot Chain in `serial.log`:**
  1. `sbm-uefi`: `sbat ok`, `target SBM Core Slot A`, `menu-ready us=1748104 arch=aarch64 targets=1`, `key c`, `uki cmdline=embedded`, `load-options embedded-repeated`, `chainload SBM Core Slot A`, `chainload method=device-path`.
  2. Linux `7.3.4-300.fc45.aarch64` kernel command line preserved embedded `roothash=d762601a29aa95db6040fc4079f9cb23738a782dbd0528f53a7723d2213bfebb` alongside UEFI handoff parameters `sbm.handoff_sha256=...` and `sbm.esp_partuuid=d611d160-e840-477b-b81a-b308ed280636`.
  3. `systemd-veritysetup-generator`: matched DPS partitions `/dev/disk/by-partuuid/d762601a-29aa-95db-6040-fc4079f9cb23` (data) and `/dev/disk/by-partuuid/738a782d-bd05-28f5-3a77-23d2213bfebb` (hash).
  4. `Finished systemd-veritysetup@root.service`, `erofs (device dm-0): mounted with root inode @ nid 38`, `SBM_TORAM_MODE=backing-protected`, `Reached target initrd-switch-root.target`.
  5. Post-switch-root: `Finished sbm-protect.service`, `Mounted boot.mount`, `Started sbm-cored.service - SBM Core privileged daemon`, `sbm-core: SBM_BOOT_METRICS mode=backing-protected mem_total_kib=3973564 mem_available_kib=3730408 kernel=7.3.4-300.fc45.aarch64`, `Reached target multi-user.target`, `Reached target graphical.target`, `sbm-core login:`.
- **Screenshot:** [`screenshots/aarch64-0.0.1-handoff.png`](../../screenshots/aarch64-0.0.1-handoff.png)

#### B. `x86_64` (`sbm-uefi-x86_64`, TCG emulation on Apple Silicon)
- **Runs observed on the exact same `.raw` image:**
  - `6b08a893-67093-422656e7f780` (4096 MiB)
  - `6b08ab26-75076-4226587f1c6e` (1024 MiB, matching `sbm-uefi-x86_64` profile memory ceiling)
- **Raw image integrity:** SHA-256 verified unchanged (`c7ff8cc1551a107e4a1d7dbc58ef027468296f946ed22c26c3158ea9f2bee7f5`) before and after both runs.
- **Harness timeout note (honest observation):** `sbm-lab`'s `effective_timeout` enforces a 720-second floor for cross-architecture `x86_64` TCG runs on `aarch64` hosts, which exceeds the 600-second command-runner limit; the guest stayed up cleanly past `sbm-core login:` until the outer shell runner terminated at 600s.
- **Observed Boot Chain in `serial-qemu.log` (`6b08ab26-75076-4226587f1c6e`, 1024 MiB):**
  1. `sbm-uefi`: `sbat ok`, `target SBM Core Slot A`, `menu-ready us=31687554 arch=x86_64 targets=1`, `key c`, `uki cmdline=embedded`, `load-options embedded-repeated`, `chainload SBM Core Slot A`.
  2. Linux `7.3.4-300.fc45.x86_64` kernel command line preserved `roothash=78dd5cd1460f0450cd4c4a4f9a44f9756ed8011462a5069d4c8c59d4fcc6c9f9` alongside `sbm.handoff_sha256=...` and `sbm.esp_partuuid=d611d160-e840-477b-b81a-b308ed280636`.
  3. `systemd-veritysetup-generator`: matched DPS partitions `/dev/disk/by-partuuid/78dd5cd1-460f-0450-cd4c-4a4f9a44f975` (data) and `/dev/disk/by-partuuid/6ed80114-62a5-069d-4c8c-59d4fcc6c9f9` (hash).
  4. `module=verity op=ctr ... error_msg='success'`, `erofs (device dm-0): mounted with root inode @ nid 38`, `SBM_TORAM_MODE=backing-protected`.
  5. Post-switch-root: `unit=sbm-cored ... res=success`, `sbm-core: SBM_BOOT_METRICS mode=backing-protected mem_total_kib=961656 mem_available_kib=743012 kernel=7.3.4-300.fc45.x86_64`, `sbm-core login:` (reached at 43s with 4096 MiB and 105s with 1024 MiB).
- **Screenshot:** [`screenshots/x86_64-0.0.1-handoff.png`](../../screenshots/x86_64-0.0.1-handoff.png)

#### C. Known Non-Blocking Lab Observation (`sbm-session`)
- In both `sbm-uefi-aarch64` (`ramfb`) and `sbm-uefi-x86_64` (`VGA`/`bochs-drm`) profiles, `sbm-session.service` (the `labwc` Wayland session) exited and restarted periodically because those UEFI-focused profiles do not attach `virtio-gpu-pci`. Full graphical `sbm-shell` / GParted verification under `virtio-gpu` is tracked in `smart-boot-menu/sbm-lab#2`.

## 4. Phase 2 & Phase 4 Verification Summary

- **Automated workspace suite (`cargo test --workspace`):** 61 tests passed (0 failed, 0 ignored), `cargo fmt --all -- --check` passed, `cargo clippy --workspace --all-targets -- -D warnings` passed.
  - `sbm-plan/tests/read_only.rs`: static source audit confirmed zero write APIs in `sbm-plan/src`.
  - `sbm-exec/tests/e2e.rs` (8 tests): Windows+BitLocker, Linux-BLS+LUKS, Apple-protected block, multi-ESP selection, small ESP/empty GPT/foreign SBM/Secure Boot gates, tampered media/drifted target rejection, host-disk/symlink safeguards, fault injection rollback & simulated crash + backup restore.
  - `sbm-release/tests/release_ab.rs` (2 tests): development TUF publish/verify, key-scope refusal, target tamper detection, anti-rollback floor, Spec 07 compatibility checks, full install (`slot-a`) -> A/B update (`slot-b`) -> rollback (`slot-a`, marking `slot-b` unhealthy, refusing unhealthy rollback) -> full multi-slot uninstall restoring original GPT `table_sha256`.
- **CLI smoke test on real `0.0.1` `release-manifest.json`:** `sbm-install release dev-publish` signed `release-manifest.json` + `.sha256`; `release verify` refused without `--allow-dev-keys` and passed for both `x86_64` and `aarch64` with `--allow-dev-keys`.
- **Read-only inspection on cloned `sbm-lab/var/fixtures/*.raw`:** `disk inspect` and `plan install` verified across cloned fixtures with before/after SHA-256 identical.

## 5. Addendum — Clean Graphical Recovery Candidate (`sbm-core` `5031613`)

`media/0.0.1.lock.toml` was updated to pin clean committed `sbm-core` `50316131251bf10fda467fddccc70931978bdc21` (`sbm-common` `b3c77141504be71bfad6602d8df628f84f704c7b`, `sbm-uefi` `653012f4b3bf0351b23aede6001ca4ca1879a0af`), resolving the `sbm-session` failure noted in Section 3.C.

- **Reproducibility (`./scripts/check-reproducible.sh media/0.0.1.lock.toml`):** Byte-identical across two independent builds for all 6 emitted files:
  - `sbm-0.0.1-uefi-dualarch.raw` (2,216,689,664 B): `7be07b851f1e61be2544027c1caaf28febcc385bf01d8978b12738bef3be64a9`
  - `sbm-0.0.1-uefi-dualarch.raw.zst` (1,756,287,279 B): `e18a41b08ac71c01883a73b8d4b94c1ad81be965f972568f93e3dbd8434b23a8`
  - `x86_64` roothash: `d4d79238973794157dba3ddb380d020262d80b228a1b672196c852043f41c5f7`
  - `aarch64` roothash: `925e22ebd0dc9ce7fb72e24c1d3787aa648cab7606124570a0ca26d13190b412`
- **Full graphical end-to-end integration (`sbm-lab test --tier integration`):** Both `aarch64` (HVF, `int-aarch64-18ebcad4c2d656f8-4847-1`, 61.3 s) and `x86_64` (TCG, `int-x86_64-18ebcae5732ae478-490e-1`, 159.1 s) passed all **9 / 9** gates on the exact same unchanged `.raw` image (UEFI menu -> Manage Computer -> dm-verity EROFS Linux -> Iced `sbm-ui` -> GParted with 1 GiB & 2 GiB virtual disks -> clean reboot back to SBM menu with `last_attempt.json` `status=confirmed` and `boot-success.json` consumed, decoy ESP & input hashes unchanged), plus `ramfb` pure software fallback and negative tampered-UKI / corrupted-dm-verity checks. Full details and screenshots are archived in `research/validation/evidence/2026-11-26-graphical-recovery-integration.md`.
