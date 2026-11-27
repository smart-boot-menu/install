# Boot Media Layout (`IMAGE_LAYOUT.md`)

Per the ADR-009 amendment and Spec 03 §9, Smart Boot Menu's **recommended** distribution consists of independent architecture-specific UEFI GPT disk images (`x86_64` and generic `aarch64`), assembled by one architecture-aware pipeline (`sbm-media`). The universal dual-architecture image (`dualarch`) remains available as an **optional experimental** preset (non-gating).

## Supported Media Targets (`offline-full` Profile)

| Target | Status | GPT Partitions | FAT32 ESP Floor | FAT32 Cluster Size | Canonical Filename |
|---|---|---|---|---|---|
| `x86_64` | **Primary recommended** | 3 (`esp`, `root-x86-64`, `root-x86-64-verity`) | 256 MiB (`>= 64 MiB` free) | 2 KiB (`~130k` clusters, FATGEN103 compliant) | `sbm-<ver>-uefi-x86_64.raw` |
| `aarch64` | **Primary recommended** | 3 (`esp`, `root-arm64`, `root-arm64-verity`) | 256 MiB (`>= 64 MiB` free) | 2 KiB (`~130k` clusters, FATGEN103 compliant) | `sbm-<ver>-uefi-aarch64.raw` |
| `dualarch` | Optional experimental (non-gating) | 5 (`esp` + both arches' root/verity) | 512 MiB (`>= 64 MiB` free) | 4 KiB (`~131k` clusters) | `sbm-<ver>-uefi-dualarch.raw` |

> **Why 2 KiB clusters at 256 MiB:** Microsoft's FAT32 specification (`FATGEN103`) requires at least **65,525 data clusters** for FAT32. With 4 KiB clusters, a 256 MiB partition drops slightly below 65,525 clusters after FAT tables and reserved sectors (~65,200 clusters) and would fall back to FAT16. Using 2 KiB clusters for `< 260 MiB` ESPs yields ~130,000 clusters — unambiguously FAT32 across UEFI firmware, Linux `vfat`, Windows, and macOS — while saving 256 MiB per single-arch image and still leaving **~178–184 MiB free** (nearly 3x the Spec 03 64 MiB floor and enough headroom for a second A/B recovery UKI).

## 1. Primary Architecture-Specific GPT Partition Tables (3 Partitions)

All partitions are 1 MiB aligned (`2048`-sector boundaries, 512-byte logical sectors; alignment overhead is `< 2 MiB` / `< 0.2%` per image and is preserved as a flash/4Kn safeguard). Protective MBR occupies LBA 0; primary GPT occupies LBAs 1–33; backup GPT occupies the final 33 sectors.

### `x86_64` (`sbm-0.0.1-uefi-x86_64.raw`)

| # | GPT Name | Partition Type GUID (DPS) | Attributes | Purpose |
|---|---|---|---|---|
| 1 | `esp` | `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (EFI System) | `0x0` | FAT32 ESP (256 MiB) holding `BOOTX64.EFI`, `sbm-core-x86_64.efi`, and SBM metadata |
| 2 | `root-x86-64` | `4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709` (Linux x86-64 root) | `0x1000000000000000` (Read-Only, bit 60) | `x86_64` EROFS root filesystem |
| 3 | `root-x86-64-verity` | `2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5` (Linux x86-64 verity) | `0x1000000000000000` (Read-Only, bit 60) | `x86_64` dm-verity hash tree |

Measured from [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml) (**1,120,927,744 B** / **1,069.0 MiB** raw; **896,029,856 B** / **854.52 MiB** `.raw.zst` at zstd level 9):
- Partition 1 (`esp`): LBAs `2048..=526335` (268,435,456 B / 256 MiB; **186,216,448 B / 177.6 MiB free**)
- Partition 2 (`root-x86-64`): LBAs `526336..=2172575` (842,874,880 B / 803.8 MiB, PARTUUID `D4D79238-9737-9415-7DBA-3DDB380D0202`)
- Partition 3 (`root-x86-64-verity`): LBAs `2172928..=2185911` (6,647,808 B / 6.3 MiB, PARTUUID `62D80B22-8A1B-6721-96C8-52043F41C5F7`)

### `aarch64` (`sbm-0.0.1-uefi-aarch64.raw`)

| # | GPT Name | Partition Type GUID (DPS) | Attributes | Purpose |
|---|---|---|---|---|
| 1 | `esp` | `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (EFI System) | `0x0` | FAT32 ESP (256 MiB) holding `BOOTAA64.EFI`, `sbm-core-aarch64.efi`, and SBM metadata |
| 2 | `root-arm64` | `B921B045-1DF0-41C3-AF44-4C6F280D3FAE` (Linux arm64 root) | `0x1000000000000000` (Read-Only, bit 60) | `aarch64` EROFS root filesystem |
| 3 | `root-arm64-verity` | `DF3300CE-D69F-4C92-978C-9BFB0F38D820` (Linux arm64 verity) | `0x1000000000000000` (Read-Only, bit 60) | `aarch64` dm-verity hash tree |

Measured from [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml) (**1,097,859,072 B** / **1,047.0 MiB** raw; **860,400,574 B** / **820.54 MiB** `.raw.zst` at zstd level 9):
- Partition 1 (`esp`): LBAs `2048..=526335` (268,435,456 B / 256 MiB; **192,636,928 B / 183.7 MiB free**)
- Partition 2 (`root-arm64`): LBAs `526336..=2126199` (819,130,368 B / 781.2 MiB, PARTUUID `925E22EB-D0DC-9CE7-FB72-E24C1D3787AA`)
- Partition 3 (`root-arm64-verity`): LBAs `2127872..=2140495` (6,463,488 B / 6.2 MiB, PARTUUID `648CAB76-0612-4570-A0CA-26D13190B412`)

## 2. Optional Experimental Dual-Architecture Table (5 Partitions)

When built with `--arch dualarch`, the same pipeline emits a 512 MiB FAT32 ESP followed by all four root/verity partitions (`root-x86-64`, `root-x86-64-verity`, `root-arm64`, `root-arm64-verity`). Measured from [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml):
- Raw image: **2,216,689,664 B** (**2,114.0 MiB** / **2.06 GiB**)
- Compressed `.raw.zst` (zstd level 9): **1,756,299,198 B** (**1,674.94 MiB**)
- ESP: 512 MiB (536,870,912 B), **379,895,808 B / 362.3 MiB free**

## 3. FAT32 ESP Directory Tree & Architecture Isolation

FAT32 volume label `SBM`, deterministic volume ID, timestamps pinned to `source_date_epoch`. Each architecture-specific image carries **only** its own architecture's bootloader and UKI; `sbm-install media verify` explicitly fails if a foreign-architecture `BOOT*.EFI` or UKI appears on a single-arch ESP:

```text
# x86_64-only ESP (256 MiB FAT32)            # aarch64-only ESP (256 MiB FAT32)
/                                            /
└── EFI/                                     └── EFI/
    ├── BOOT/                                    ├── BOOT/
    │   └── BOOTX64.EFI                          │   └── BOOTAA64.EFI
    └── sbm/                                     └── sbm/
        ├── media.json                               ├── media.json
        ├── policy.json                              ├── policy.json
        ├── state/                                   ├── state/
        ├── handoff/                                 ├── handoff/
        └── recovery/                                └── recovery/
            ├── manifest.json                            ├── manifest.json
            └── slot-a/                                  └── slot-a/
                └── sbm-core-x86_64.efi                      └── sbm-core-aarch64.efi
```

(`dualarch` includes both `BOOTX64.EFI`/`BOOTAA64.EFI` and both `slot-a/sbm-core-*.efi` entries in one 512 MiB ESP.)

## 4. Discoverable Partitions Specification (DPS) Roothash-to-PARTUUID Binding

Each architecture's `root-*` and `root-*-verity` partition unique GUIDs are derived directly from the 32-byte SHA-256 `roothash=` embedded in that architecture's UKI `.cmdline` section per systemd's Discoverable Partitions Specification:

- `root` PARTUUID = first 16 bytes of `roothash` (formatted as RFC 4122 big-endian text)
- `verity` PARTUUID = last 16 bytes of `roothash`

At assembly time and during `sbm-install media verify`, `sbm-media` recomputes the entire dm-verity Merkle hash tree from the raw root partition bytes, verifies that it matches the verity partition's superblock and root hash, verifies that the UKI `.cmdline` `roothash=` matches, and verifies that the GPT PARTUUIDs match the split roothash.

## 5. Installed-on-Target ESP Layout (Image-File Installer & A/B Updates)

When `sbm-install` installs SBM onto an existing target disk image's ESP, it **never** overwrites existing OS bootloaders (`EFI/Microsoft/Boot/bootmgfw.efi`, `EFI/systemd/*`, `EFI/fedora/*`, `EFI/ubuntu/*`, etc.). It writes strictly under `EFI/sbm/` (and optionally `EFI/BOOT/BOOT{X64,AA64}.EFI` only when absent and `--write-fallback` is requested):

```text
EFI/sbm/
├── sbm-x86_64.efi          (or sbm-aarch64.efi)
├── policy.json
├── install.json            # InstallReceipt tracking exact files & partitions owned by SBM
└── recovery/
    ├── manifest.json       # active_slot: "slot-a" or "slot-b"
    ├── slot-a/
    │   └── sbm-core-<arch>.efi
    └── slot-b/             # Added by A/B update (sbm-install update apply)
        └── sbm-core-<arch>.efi
```

## 6. Determinism Guarantees

Every byte of the output `.raw`, `.raw.zst`, `.sha256`, `release-manifest.v1.json`, and `build-receipt.json` is deterministic given identical inputs, `git_commit`, and `source_date_epoch`:

1. Disk GUID and ESP PARTUUID are derived via SHA-256 domain separation from the target architecture set and pinned lockfile inputs.
2. Root and verity PARTUUIDs are derived from the dm-verity roothash.
3. FAT32 volume serial number is derived deterministically; all FAT timestamps are fixed to `source_date_epoch`; files are inserted in sorted path order.
4. JSON files (`media.json`, `policy.json`, `manifest.json`, `release-manifest.v1.json`, `build-receipt.json`) are serialized deterministically with trailing newlines and zero host filesystem paths.
5. Zstd compression runs single-threaded (`nbWorkers=0`) with pinned compression level and deterministic framing.
