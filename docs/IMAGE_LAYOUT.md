# Dual-Architecture Boot Media Layout (`IMAGE_LAYOUT.md`)

Smart Boot Menu ships as a single reproducible UEFI GPT disk image that boots on both `x86_64` and `aarch64` UEFI systems. One 512 MiB FAT32 EFI System Partition carries both architectures' menu binaries and Unified Kernel Images (UKIs), followed by each architecture's dm-verity-protected EROFS root and hash-tree partitions.

## High-Level GPT Partition Table

All partitions are 1 MiB aligned (2048-sector boundaries, 512-byte logical sectors). Protective MBR occupies LBA 0; primary GPT occupies LBAs 1–33; backup GPT occupies the final 33 sectors.

| # | GPT Name | Partition Type GUID (DPS) | Attributes | Purpose |
|---|---|---|---|---|
| 1 | `esp` | `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (EFI System) | `0x0` | Shared FAT32 ESP (512 MiB) holding `sbm-uefi`, `sbm-core` UKIs, recovery manifest, policy, and integrity metadata |
| 2 | `root-x86-64` | `4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709` (Linux x86-64 root) | `0x1000000000000000` (Read-Only, bit 60) | `x86_64` EROFS root filesystem |
| 3 | `root-x86-64-verity` | `2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5` (Linux x86-64 verity) | `0x1000000000000000` (Read-Only, bit 60) | `x86_64` dm-verity hash tree |
| 4 | `root-arm64` | `B921B045-1DF0-41C3-AF44-4C6F280D3FAE` (Linux arm64 root) | `0x1000000000000000` (Read-Only, bit 60) | `aarch64` EROFS root filesystem |
| 5 | `root-arm64-verity` | `DF3300CE-D69F-4C92-978C-9BFB0F38D820` (Linux arm64 verity) | `0x1000000000000000` (Read-Only, bit 60) | `aarch64` dm-verity hash tree |

### Exact Layout of `sbm-0.0.1-uefi-dualarch.raw` (Real Core Candidate)

Built from [`media/0.0.1.lock.toml`](../media/0.0.1.lock.toml) (total size **2,215,641,088 bytes** / 2.06 GiB; compressed `.raw.zst` **1,754,487,243 bytes** / 1.63 GiB):

- Disk GUID: `B8A0E22A-C04B-4175-B8BB-F9A71BE031E2` (derived deterministically from inputs)
- Partition 1 (`esp`): LBAs `2048..=1050623` (536,870,912 B / 512 MiB, PARTUUID `D611D160-E840-477B-B81A-B308ED280636`)
- Partition 2 (`root-x86-64`): LBAs `1050624..=2695247` (842,047,488 B / 803.0 MiB, PARTUUID `78DD5CD1-460F-0450-CD4C-4A4F9A44F975`)
- Partition 3 (`root-x86-64-verity`): LBAs `2697216..=2710191` (6,643,712 B / 6.3 MiB, PARTUUID `6ED80114-62A5-069D-4C8C-59D4FCC6C9F9`)
- Partition 4 (`root-arm64`): LBAs `2711552..=4309903` (818,356,224 B / 780.4 MiB, PARTUUID `D762601A-29AA-95DB-6040-FC4079F9CB23`)
- Partition 5 (`root-arm64-verity`): LBAs `4311040..=4323647` (6,455,296 B / 6.2 MiB, PARTUUID `738A782D-BD05-28F5-3A77-23D2213BFEBB`)

## Discoverable Partitions Specification (DPS) Roothash-to-PARTUUID Binding

Each architecture's `root-*` and `root-*-verity` partition unique GUIDs are NOT random; they are derived directly from the 32-byte SHA-256 `roothash=` embedded in that architecture's UKI `.cmdline` section per systemd's Discoverable Partitions Specification:

- `root` PARTUUID = first 16 bytes of `roothash` (formatted as RFC 4122 big-endian text)
- `verity` PARTUUID = last 16 bytes of `roothash`

At assembly time and during `sbm-install media verify`, `sbm-media` recomputes the entire dm-verity Merkle hash tree from the raw root partition bytes, verifies that it matches the verity partition's superblock and root hash, verifies that the UKI `.cmdline` `roothash=` matches, and verifies that the GPT PARTUUIDs match the split roothash.

At boot time, `systemd-veritysetup-generator` inside the `sbm-core` initrd locates `/dev/disk/by-partuuid/<root>` and `/dev/disk/by-partuuid/<verity>` automatically with zero hardcoded device paths (`/dev/sda`, `/dev/vda`, etc.).

## FAT32 ESP Directory Tree

FAT32 volume label `SBM`, deterministic volume ID (`E9C83BF8` for `0.0.1`), 4 KiB clusters, timestamps pinned to `source_date_epoch`:

```text
/
└── EFI/
    ├── BOOT/
    │   ├── BOOTX64.EFI                         # sbm-uefi x86_64 menu binary (removable fallback)
    │   └── BOOTAA64.EFI                        # sbm-uefi aarch64 menu binary (removable fallback)
    └── sbm/
        ├── media.json                          # Self-describing integrity manifest (ESP files + partitions)
        ├── policy.json                         # Initial BootPolicy (sbm-common schema 1.0)
        └── recovery/
            ├── manifest.json                   # RecoveryManifest (active_slot = "slot-a", both arches)
            └── slot-a/
                ├── sbm-core-x86_64.efi         # x86_64 Unified Kernel Image (~80.9 MiB)
                └── sbm-core-aarch64.efi        # aarch64 Unified Kernel Image (~74.5 MiB)
```

For `sbm-0.0.1-uefi-dualarch.raw`, the 512 MiB ESP holds ~150 MiB of payloads and leaves **362 MiB (379,908,096 B) free**, enough headroom for an additional A/B recovery slot (`slot-b`) during updates.

## Installed-on-Target ESP Layout (Phase 2 & Phase 4)

When `sbm-install` installs SBM onto an existing target disk's ESP, it **never** overwrites existing OS bootloaders (`EFI/Microsoft/Boot/bootmgfw.efi`, `EFI/systemd/*`, `EFI/fedora/*`, `EFI/ubuntu/*`, etc.). It writes strictly under `EFI/sbm/` (and optionally `EFI/BOOT/BOOT{X64,AA64}.EFI` only when absent and `--write-fallback` is requested):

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

Because `install.json` records the SHA-256 and exact path/PARTUUID of every file and partition SBM created across both `slot-a` and `slot-b`, `sbm-install plan uninstall` + `exec uninstall` removes only SBM-owned artifacts and restores the target GPT table cleanly.

## Determinism Guarantees

Every byte of the output `.raw` image and `.raw.zst` archive is deterministic given identical inputs and `source_date_epoch`:

1. Disk GUID and ESP PARTUUID are derived via SHA-256 domain separation from the pinned lockfile inputs.
2. Root and verity PARTUUIDs are derived from the dm-verity roothash.
3. FAT32 volume serial number is derived deterministically; all FAT timestamps are fixed to `source_date_epoch`; files are inserted in sorted path order.
4. JSON files (`media.json`, `policy.json`, `manifest.json`) are serialized deterministically with trailing newlines.
5. Zstd compression runs single-threaded (`nbWorkers=0`) with pinned compression level and embedded checksums disabled/consistent across invocations.
