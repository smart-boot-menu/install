# Smart Boot Menu — Installer Safety Research & Engineering Controls

**Status:** Phase 3 safety specification and analysis (2026-11-26)  
**Scope:** Applies to `sbm-media`, `sbm-plan`, `sbm-exec`, `sbm-release`, and `sbm-install`.  
**Normative References:** `docs/threat-model/README.md`, `docs/specifications/03-efi-linux-handoff-and-recovery.md`, `docs/specifications/04-storage-and-installation-plans.md`, `docs/specifications/07-releases-compatibility-and-diagnostics.md`, `docs/apple-silicon.md`.

Smart Boot Menu operates at Ring 0 UEFI (`sbm-uefi`) and privileged Linux root (`sbm-core`). An installer error can make a user's machine unbootable, lock a BitLocker volume into recovery, or corrupt an operating system partition. This document records the safety analysis for every high-risk platform boundary and maps each hazard to concrete, tested engineering controls.

---

## 0. Honest Capability & Verification Matrix

| Capability | Status | Enforcement in this milestone |
|---|---|---|
| Regular disk image file discovery & planning (`sbm-plan`) | **Verified** | Strictly read-only crate; static audit test rejects any write API in `sbm-plan/src`. |
| Regular disk image file execution, backup & restore (`sbm-exec`) | **Verified** | Rejects device nodes, raw namespaces, symlinks; backup + fsynced JSONL log + post-verify + automatic rollback. |
| Physical disk installation (Windows / Linux host block devices) | **Not implemented** | Hard-blocked by `reject_device_path` and `TargetImage::open`. |
| UEFI NVRAM `Boot####` / `BootOrder` edits | **Deferred** | Never written (`firmware_boot_entry: "not-written"`, `boot_order_changed: false`). |
| Partition shrinking / filesystem resizing | **Out of scope** | Purely additive placement into existing unallocated GPT space; blocked if none fits. |
| Native Apple Silicon installation | **Out of scope** | Hard-blocked (`ProtectedAppleSystem`); delegated to `sbm-as` (`docs/apple-silicon.md`). |
| Production Secure Boot / production TUF root signing | **Deferred** | Development builds are unsigned; Phase 4 TUF prototype uses explicitly labelled development keys only. |

---

## 1. Secure Boot

### Hazard
UEFI firmware with Secure Boot enabled rejects any PE32+ image not signed by a key in `db` (or via `shim` + MOK) and revokes vulnerable binaries via `dbx` and `.sbat` generations. Furthermore, `systemd-stub` treats UEFI load options differently depending on Secure Boot state:
- **Secure Boot disabled:** if EFI load options are passed to a UKI, `systemd-stub` replaces the embedded `.cmdline` section with the passed load options (dropping `roothash=`, `console=`, `sbm.toram=auto` unless repeated).
- **Secure Boot enabled:** `systemd-stub` ignores external load options when an embedded `.cmdline` exists.

### Controls
1. **Menu-side `.cmdline` preservation:** `sbm-uefi` (`562b227`) repeats the UKI's embedded `.cmdline` before appending `sbm.handoff_sha256=` tokens (`load-options embedded-repeated`), so `roothash=` survives with Secure Boot disabled while Secure Boot enabled continues to use the signed embedded `.cmdline`.
2. **SBAT metadata verification:** `sbm-media` requires `.sbat` on production menus and records PE Authenticode signature presence (`PeInfo::signed`) and `DLL_NX_COMPAT`.
3. **Planner Secure Boot gate (`sbm-plan::install::secure_boot_gate`):**
   - `SecureBootInput::Disabled` -> `Pass`.
   - `SecureBootInput::Enabled` with unsigned menu/UKI -> **`Block`** (`secure-boot`). The user must either disable Secure Boot for testing or wait for signed production releases.
   - `SecureBootInput::Enabled` with signed binaries -> `Warn` (this tool does not validate the firmware's `db`/`dbx` trust chain).
   - `SecureBootInput::SetupMode` -> `Warn` (the installer never auto-enrolls `PK`/`KEK`/`db`).
   - `SecureBootInput::Unknown` -> `Warn` requiring explicit `--ack secure-boot-unknown`. Because SBM does not overwrite existing bootloaders or `BootOrder`, an unsigned menu rejected by Secure Boot leaves the host OS bootable via its existing firmware entry.

---

## 2. BitLocker and TPM PCR Implications

### Hazard (Threat Model Invariant 3)
Windows BitLocker commonly seals its Volume Master Key (VMK) against TPM 2.0 Platform Configuration Registers:
- **PCR 4:** UEFI Boot Manager code and boot attempts (launching a different EFI binary before `bootmgfw.efi` changes PCR 4).
- **PCR 7:** Secure Boot policy, `PK`/`KEK`/`db`/`dbx`, and the certificate used to verify the loaded EFI binary (enrolling a MOK or disabling Secure Boot changes PCR 7).
- **PCR 11:** BitLocker Access Control / UKI measurements on newer Windows builds.

If SBM is placed ahead of Windows Boot Manager in `BootOrder`, or if Secure Boot is toggled to run an unsigned menu, Windows will enter the **48-digit BitLocker Recovery screen** on next boot. If the user does not have their recovery key, data loss is permanent.

### Controls
1. **Signature-first detection (`sbm-plan::detect`):** `-FVE-FS-` at byte offset 3 of a partition is tested *before* NTFS and FAT (BitLocker volumes carry a FAT-like boot sector signature `0x55 0xAA`). Detected partitions are classified as `PartitionProtectionClass::ProtectedEncrypted`.
2. **Never opened, mounted, resized, or written:** `StorageOperationPlan::blocks_by_default_safety()` hard-blocks any plan whose `touched_protected_classes` contains `ProtectedEncrypted`.
3. **Mandatory acknowledgement gate (`bitlocker`):** Whenever any BitLocker partition is found on the disk, `plan_install` emits a `Warn` gate requiring `--ack bitlocker-recovery-key` explaining the PCR 4/7/11 impact and instructing the operator to have the 48-digit recovery key available.
4. **No `BootOrder` edits in this milestone:** Because `BootOrder` is untouched, installing onto a disk does not alter the default Windows boot path unless the user explicitly selects SBM from the firmware boot menu.
5. **Requirement for future physical-host installers:** Before any future milestone writes `BootOrder` or modifies Secure Boot state on a Windows host with BitLocker enabled, it MUST verify BitLocker protector status (`manage-bde -status` / WMI `Win32_EncryptableVolume`), require explicit confirmation of recovery key backup, and recommend 1-reboot suspension (`manage-bde -protectors -disable C: -RebootCount 1`) rather than silent modification.

---

## 3. EFI System Partition (ESP) Capacity

### Hazard
Real-world ESP sizes vary widely:
- Windows 10/11 default on 512e disks: **100 MiB** (often ~60–70 MiB free after Windows Boot Manager, fonts, and firmware capsules).
- Windows default on 4Kn disks: **260 MiB**.
- macOS Intel / OEM laptops: **200–300 MiB**.
- Modern Linux distributions (Fedora, Ubuntu, systemd-boot): **512 MiB–1 GiB**.

Measured SBM 0.0.1 artifact sizes:
- `sbm-uefi` menu: ~231 KiB (`x86_64`), ~206 KiB (`aarch64`).
- Real `sbm-core` UKI (Fedora 45 kernel + initrd): **80.9 MiB** (`x86_64`), **74.5 MiB** (`aarch64`).
- `manifest.json`, `policy.json`, `install.json`: < 4 KiB combined.

A 100 MiB Windows ESP **cannot** fit a real 80.9 MiB `sbm-core` UKI alongside Windows Boot Manager, and even a 200 MiB ESP cannot hold both `slot-a` and `slot-b` UKIs simultaneously (~162 MiB) for A/B atomic updates.

### Controls
1. **Cluster-rounded capacity calculation (`sbm-plan::install`):** Every planned file size is rounded up to the target ESP's actual FAT cluster size (`esp.cluster_size`), plus one cluster per newly created directory, plus a mandatory **1 MiB safety margin** (`ESP_MARGIN`).
2. **Hard block on insufficient space (`esp-space`):** If `esp.free_bytes < esp_required + ESP_MARGIN`, planning **blocks** rather than letting FAT writes fail mid-install.
3. **A/B headroom warning (`esp-ab-headroom`):** If `slot-a` fits but remaining free space cannot hold a second UKI (`slot-b`), planning emits a `Warn` gate so the operator knows A/B updates will need a larger ESP (or an external/USB SBM medium).
4. **FAT type check (`esp-fat`):** UEFI specifies FAT32 for fixed-disk ESPs; FAT12/FAT16 ESPs trigger a warning.
5. **Removable media sizing (`sbm-media::esp`):** Assembled dual-arch USB media enforce at least **512 MiB** ESP and at least **64 MiB** free after both menus, both UKIs, and metadata.

---

## 4. Windows Fast Startup and Hibernation

### Hazard
Windows Fast Startup (enabled by default since Windows 8) hibernates the kernel session into `hiberfil.sys` on shutdown instead of performing a clean unmount. While hibernated:
- NTFS volumes hold dirty journal state and cached metadata in `hiberfil.sys`.
- On some systems, Windows also caches ESP state or pending firmware updates across fast-boot cycles.
- Modifying partitions or booting into a Linux recovery environment that mounts a hibernated NTFS volume can corrupt user data or prevent Windows from resuming.

### Controls
1. **Never mount or touch NTFS:** `sbm-plan` reads only the first 68 KiB of non-ESP partitions for signature classification; `sbm-exec` never writes outside unallocated GPT space and the ESP.
2. **Explicit Windows hibernation warning (`windows-hibernation`):** Whenever discovery sees `Content::Ntfs`, `Content::Bitlocker`, or `LoaderKind::WindowsBootManager`, `plan_install` emits a `Warn` gate noting that Fast Startup/hibernation cannot be reliably inferred from a raw image and instructing operators on real hardware to perform a full shutdown (`shutdown /s /t 0`) and disable Fast Startup before installing.
3. **Future Windows-host installer requirement:** Query `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled` and reject or warn on pending `hiberfil.sys` / BitLocker recovery state before scheduling any boot changes.

---

## 5. Existing Linux Bootloaders and Encrypted Root Volumes

### Hazard
Linux installations place loaders across multiple conventions on the ESP:
- Signed boot chains: `EFI/<distro>/shimx64.efi`, `mmx64.efi` (MokManager), `fbx64.efi` (fallback), `grubx64.efi`, `grub.cfg`.
- `systemd-boot`: `EFI/systemd/systemd-bootx64.efi`, `loader/loader.conf`, `loader/entries/*.conf` (Boot Loader Specification).
- Direct UKIs: `EFI/Linux/*.efi`.
- Alternative boot managers: `EFI/refind/refind_*.efi`.
- Full-disk encryption: LUKS1/LUKS2 (`LUKS\xba\xbe`), sometimes with TPM2-sealed slots (`systemd-cryptenroll --tpm2-device=auto`) bound to PCR 7/11/14.

### Controls
1. **Loader and BLS inventory (`sbm-plan::esp_scan`):** Classifies Windows, Shim, Shim helpers, GRUB, `systemd-boot`, rEFInd, Linux UKIs, removable fallback (and identifies which loader `EFI/BOOT/BOOT*.EFI` is a byte-identical copy of), Apple loaders, and BLS `.conf` entries.
2. **Strictly additive ESP policy:** SBM writes only under `EFI/sbm/` (and `EFI/BOOT/BOOT<ARCH>.EFI` *only* when `--write-fallback` is requested *and* the path is absent). Every existing ESP file is recorded in `plan.preserved_files` and verified byte-for-byte unchanged (size + SHA-256) in post-verification.
3. **LUKS protection (`luks`):** LUKS partitions are classified `ProtectedEncrypted`, never touched, and emit a `Warn` noting that TPM-sealed LUKS keys may require re-enrollment if PCR policy covers the boot path.
4. **Receipt-verified uninstall:** Uninstall deletes only files listed in `EFI/sbm/install.json` whose current SHA-256 still matches the receipt (plus SBM runtime files under `EFI/sbm/state/` and `EFI/sbm/handoff/`). If another OS later replaces `EFI/BOOT/BOOTX64.EFI`, its digest mismatches the receipt and uninstall **blocks** instead of deleting the other OS's bootloader.

---

## 6. Multiple Disks and Multiple ESPs

### Hazard
Dual-boot and workstation setups frequently have:
- Multiple disks (NVMe + SATA + removable USB), where OS device names (`/dev/sda`, `/dev/nvme0n1`, `\\.\PhysicalDrive0`) can renumber across reboots.
- Multiple ESPs on the same disk (e.g., an OEM Windows ESP plus a separate Linux ESP). Installing SBM to the wrong ESP leaves firmware booting the other ESP or creates confusing duplicate menus.

### Controls
1. **Stable disk identity (`sbm-plan::discover::stable_id_for`, Spec 04):** Priority order `wwn:<id>` > `eui64:<id>` > `gpt:<disk-guid>` > `model-serial:<sha256>`. Volatile OS device names are never stored as plan targets.
2. **Optimistic concurrency locks:** Every plan pins `target.identity.stable_id`, `expected_partition_table_sha256`, and `target.esp.fingerprint`. `sbm-exec` re-discovers the target before writing a single byte and aborts if anything drifted.
3. **Ambiguous ESP hard block (`esp-select`):** When more than one ESP exists on a disk, `plan_install` and `plan_uninstall` **block** and list all ESP partition numbers and PARTUUIDs, requiring explicit `--esp <PARTUUID>`.
4. **Multi-ESP warning & isolation (`multiple-esps`):** Even with `--esp` selected, the plan warns that firmware may boot from another ESP, and `sbm-exec` mounts only the selected ESP slice (`Slice::writable`), leaving every other ESP byte-for-byte untouched (verified in `multi_esp_requires_selection_and_preserves_other_esp`).

---

## 7. Firmware NVRAM Variable Limitations

### Hazard
UEFI `Boot####` and `BootOrder` entries live in motherboard SPI flash NVRAM:
- Consumer laptops (especially older HP/Lenovo/Dell UEFI implementations) often have small NVRAM partitions (64–256 KiB) with fragile garbage collection. Exceeding ~50% NVRAM usage or creating malformed `EFI_LOAD_OPTION` structures has historically bricked real firmware.
- Some firmware ignores `BootOrder` changes or aggressively resets `BootOrder` back to Windows Boot Manager unless the fallback path is used.
- Modifying host NVRAM during development or automated tests violates workstation safety rules.

### Controls
1. **Zero NVRAM writes in this milestone:** Neither `sbm-plan` nor `sbm-exec` links against or invokes `efibootmgr`, `bcdedit`, `nvram`, `bless`, or `efivarfs`. Every plan records `boot_registration.firmware_boot_entry = "not-written"` and `boot_order_changed = false`.
2. **Future hardware milestone requirements:**
   - Check available NVRAM storage (`QueryVariableInfo` on UEFI/Windows or `/sys/firmware/efi/efivars` free-space checks on Linux) and refuse to write if free space is below a conservative safety floor (e.g., 32 KiB).
   - Never delete or overwrite existing OS `Boot####` entries; create a new SBM entry and back up the full prior `BootOrder` into `install.json` and the backup directory.
   - Make `BootOrder` promotion opt-in and gated behind the BitLocker recovery-key check.

---

## 8. Power-Loss Behavior and Crash Consistency

### Hazard (Threat Model T12)
A sudden power loss, kernel panic, or process kill during installation can leave:
- Partially copied partition data,
- Mismatched primary vs backup GPT headers/entries,
- A half-populated `EFI/sbm/` directory or corrupted FAT cluster chain.

### Controls
1. **Pre-write verified backup (`sbm-exec::backup`):** Before the first write to the target image, `take_backup` copies the protective MBR + primary GPT (`gpt-primary.bin`), backup GPT (`gpt-backup.bin`), and the entire ESP (`esp.img`, written sparsely) into a **new, empty** backup directory, hashes both source and copy, and commits `backup.json` atomically via staged rename. Reusing a non-empty backup directory is refused.
2. **Fsynced JSONL operation log (`sbm-exec::oplog`):** Every phase transition appends a structured JSON line and calls `flush()` + `sync_data()`.
3. **Crash-safer write order (`sbm-exec::install`):**
   1. Copy root and dm-verity partition images into **unallocated space** (invisible to the OS and firmware until GPT is updated), `sync_data()`, verify SHA-256.
   2. Update GPT in place via `gpt::rewrite_entries`: write & sync the **backup** entry array and header first, then write & sync the **primary** entry array and header. An interruption leaves at least one internally consistent GPT copy matching either the old or the new table.
   3. Mount the target ESP through a bounded `Slice::writable`, add directories and files without overwriting anything, write `EFI/sbm/install.json` **last**, unmount cleanly, and `sync_all()`.
   4. Post-verify: preserved partitions unchanged, new partitions present and hash-verified, full dm-verity tree recomputed against the installed UKI's `.cmdline` `roothash=`, preserved ESP files unchanged, receipt present and valid.
4. **Incomplete-install detection:** Because `install.json` is written last, any crash before the receipt leaves `EFI/sbm/` in `SbmPresence::Foreign` ("no install receipt"). Subsequent `plan install` and `plan uninstall` runs refuse to guess and direct the operator to `exec restore`.
5. **Automatic rollback and explicit restore:** Any non-crash error after backup automatically runs `restore()`, putting MBR, both GPTs, and the ESP back byte-for-byte. Simulated power loss (`FaultInjection::CrashAfter`) skips rollback and is recovered cleanly by `sbm-install exec restore`, which verifies every backup region's SHA-256 before writing a byte to the target.
6. **Honest limit:** FAT32 is not a journaled filesystem. On physical hardware, a power loss inside the kernel's block cache while mutating FAT tables can require `fsck.vfat` or restoring `esp.img` from backup. Partition resizing and destructive formatting are **never** transactional and remain out of scope.

---

## 9. Apple-Protected Storage Layouts

### Hazard (Threat Model Invariant 4)
Apple Silicon Macs do not boot generic UEFI firmware directly; they boot through `Boot ROM -> iBoot1/LLB -> LocalPolicy (SEP-signed) -> m1n1 -> U-Boot -> UEFI`. Modifying `iSCPreboot`, `RecoveryOS`, `Apple_APFS` containers, or `LocalPolicy` from generic GPT/UEFI tools can render macOS unbootable or require DFU IPSW restore. Even Intel Macs store firmware updates and recovery metadata in `EFI/APPLE/` and APFS containers.

### Controls
1. **Detection (`sbm-plan::discover` & `detect`):** Any partition with Apple GPT type GUIDs (`Apple_APFS`, `Apple_HFS`, `Apple_Boot`) or on-disk APFS (`NXSB` at +32) / HFS+ (`H+`/`HX` at +1024) signatures is classified as `PartitionProtectionClass::ProtectedAppleSystem`.
2. **Hard block (`apple`):** Both `plan_install` and `plan_uninstall` emit a `Block` gate on any disk containing an Apple-protected partition, and `StorageOperationPlan::blocks_by_default_safety()` independently forbids touching `ProtectedAppleSystem`.
3. **Delegation:** Apple Silicon support is strictly delegated to `sbm-as` and documented in `docs/apple-silicon.md`. No `bless`, `diskutil`, or `kmutil` commands are ever invoked.

---

## 10. Host-Disk and Development-Workstation Safeguards

To guarantee that automated tests and development runs can never harm the host workstation:
1. **Crate-level privilege separation:** `sbm-plan` has no write APIs anywhere in `src/` (enforced by `crates/sbm-plan/tests/read_only.rs`).
2. **Namespace rejection (`sbm-media::safety::reject_device_path`):** Refuses `/dev`, `/dev/*`, `/devices/*`, `/sys/*`, `/proc/*`, `\\.\*`, `\\?\GLOBALROOT*`, `//./*`, and any path containing `PhysicalDrive`, `\Harddisk`, `\Device\`, `\CdRom`, or `Volume{` — both syntactically and after `canonicalize()`.
3. **TOCTOU-resistant file opening (`open_regular_input`, `TargetImage::open`):** Uses `symlink_metadata` (`lstat`) to verify a real non-symlink regular file before `open` (without `create` or `truncate` for targets), then compares `file.metadata()` (`fstat`) `(dev, ino)` on Unix to catch swaps between `lstat` and `open`.
4. **No source/target aliasing:** `execute_install` rejects runs where `target` and `media` resolve to the same inode.
5. **Bounded partition slices (`Slice::read_only`, `Slice::writable`):** The FAT filesystem library (`fatfs`) never receives the raw disk file handle — only a byte-range-clamped `Slice` covering the single target ESP partition.
6. **In-repo test scratch only:** All test artifacts and scratch images stay inside `target/` or gitignored `build/`; nothing is written to `/tmp`, `/var/folders`, or outside the repository.
