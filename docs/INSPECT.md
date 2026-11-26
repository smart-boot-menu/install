# Inspecting Media & Target Disk Images (`INSPECT.md`)

`sbm-install` lets you inspect boot media and target disk images without mounting filesystems, without elevated privileges, and without writing a single byte to the inspected image.

All inspection commands reject device nodes, raw disk paths (`/dev/*`, `/dev/rdisk*`, `\\.\PhysicalDrive*`), and non-regular files.

## 1. Inspecting SBM Boot Media (`media inspect`, `media verify`, `media cat`)

### Structural & Cryptographic Verification

```bash
# Full structural + PE + UKI + roothash + full dm-verity Merkle tree check
sbm-install media verify build/out/release/sbm-0.0.1-uefi-dualarch.raw

# Machine-readable JSON output
sbm-install media verify build/out/release/sbm-0.0.1-uefi-dualarch.raw --json
```

`media verify` checks:
- Protective MBR, primary GPT header & entry array CRC32, backup GPT header & entry array CRC32
- 1 MiB alignment and non-overlapping extents
- Presence of FAT32 ESP + `root-x86-64` / `root-x86-64-verity` + `root-arm64` / `root-arm64-verity`
- PE machine types (`0x8664` / `0xaa64`) for both `sbm-uefi` menus and `sbm-core` UKIs
- `EFI/sbm/recovery/manifest.json` and `EFI/sbm/policy.json` parse against `sbm-common` schemas
- `EFI/sbm/media.json` matches every ESP file and every raw partition SHA-256
- Every `roothash=` embedded in each UKI `.cmdline` matches both GPT PARTUUIDs and the recomputed dm-verity root hash over the raw root and hash partitions

### Listing Partitions and ESP Files

```bash
sbm-install media inspect build/out/release/sbm-0.0.1-uefi-dualarch.raw
sbm-install media inspect build/out/release/sbm-0.0.1-uefi-dualarch.raw --json
```

### Reading Individual Files Inside the ESP (`media cat`)

```bash
sbm-install media cat build/out/release/sbm-0.0.1-uefi-dualarch.raw EFI/sbm/recovery/manifest.json
sbm-install media cat build/out/release/sbm-0.0.1-uefi-dualarch.raw EFI/sbm/policy.json
sbm-install media cat build/out/release/sbm-0.0.1-uefi-dualarch.raw EFI/sbm/media.json
```

### Verifying an Upstream `sbm-core` Image Before Assembly

```bash
sbm-install media check-core build/inputs-0.0.1/sbm-core-x86-64.raw --arch x86_64
sbm-install media check-core build/inputs-0.0.1/sbm-core-arm64.raw --arch aarch64
```

## 2. Inspecting Arbitrary Target Disk Images (`disk inspect`)

`sbm-install disk inspect` uses the strictly read-only `sbm-plan` crate (verified by a static audit test that prohibits write APIs).

```bash
sbm-install disk inspect path/to/target.raw
sbm-install disk inspect path/to/target.raw --json
```

What `disk inspect` reports:
- **Stable disk identity:** GPT disk GUID, MBR signature, partition count, total size, GPT table SHA-256, and read-only status
- **GPT health:** header/backup consistency, CRC checks, unallocated free extents
- **Per-partition classification:** DPS/GPT type, protection class (`ProtectedAppleSystem`, `MicrosoftReserved`, `EfiSystem`, `Normal`), and content signatures (FAT16/FAT32, NTFS, ext4, Btrfs, XFS, BitLocker `-FVE-FS-`, LUKS1/LUKS2, Windows `hiberfil.sys` indicator, APFS container)
- **ESP bootloader inventory:** Microsoft Boot Manager (`EFI/Microsoft/Boot/bootmgfw.efi`), `systemd-boot`, GRUB, shim, rEFInd, fallback `EFI/BOOT/BOOT*.EFI`, existing SBM installation (`Absent`, `Installed { receipt }`, or `Foreign`)

## 3. Dry-Run Install & Uninstall Planning (`plan install`, `plan uninstall`)

```bash
# Plan an install against an ordinary disk image file (never writes to target)
sbm-install plan install \
  --target path/to/target.raw \
  --media build/out/release/sbm-0.0.1-uefi-dualarch.raw \
  --release-manifest build/out/release/release-manifest.json \
  --secure-boot disabled \
  --out build/plan-install.json

# Plan an uninstall against an installed image file
sbm-install plan uninstall \
  --target path/to/target.raw \
  --out build/plan-uninstall.json
```

Every plan reports:
- Pass / Warn / AckRequired / Blocked safety gates
- Exact `StorageOperationPlan` and new partition LBAs/PARTUUIDs
- Exact ESP free-space budget and headroom check
- Complete list of preserved existing bootloader files (with pre-install SHA-256 digests)
- Exact backup regions (`MBR + primary GPT`, `backup GPT`, `ESP raw slice`)

## 4. Verifying an Image Was Not Modified

Because `sbm-plan` never opens target files for writing, hashing before and after any `inspect` or `plan` command will always match:

```bash
shasum -a 256 target.raw
sbm-install disk inspect target.raw >/dev/null
shasum -a 256 target.raw
```
