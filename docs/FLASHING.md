# Hardware Flashing Guide (`FLASHING.md`)

> **WARNING — Read Before Writing Any Physical USB Drive:**
> `sbm-install` itself **intentionally refuses** to open or write to physical block devices in 0.0.1. Flashing a removable USB drive for physical hardware testing is a **manual, explicitly user-authorized step** performed with OS utilities outside automated tests. Writing to the wrong block device will destroy data permanently.

## Scope & Safety Rules

1. **Removable USB media only:** Flash only to a dedicated, expendable removable USB drive (`>= 2 GiB` recommended for the ~1.05 GiB primary `x86_64` or `aarch64` image; `>= 4 GiB` if testing the optional experimental 2.06 GiB `dualarch` image). **Never** flash to an internal system disk, backup drive, or Time Machine volume.
2. **Never run flashing commands automatically:** Agents and CI scripts must never run `dd`, `diskutil eraseDisk`, `wipefs`, `parted`, `bless`, or `efibootmgr` against host hardware.
3. **Verify before flashing:** Always verify the image's SHA-256 checksum, architecture (`--arch`), `release-manifest.v1.json`, and internal dm-verity integrity before copying it to USB.
4. **No Apple Silicon native installation:** Do not use this image to modify an Apple Silicon Mac's internal SSD or `LocalPolicy`; see [`docs/apple-silicon.md`](apple-silicon.md).

## Step 1: Verify the Downloaded or Built Image

Pick the image matching your target machine's UEFI architecture (`ARCH=x86_64` for standard x86_64 PCs or `ARCH=aarch64` for generic UEFI ARM64 hardware):

```bash
ARCH=x86_64   # or aarch64
IMG="sbm-0.0.1-uefi-${ARCH}.raw"

# If starting from the compressed release archive:
shasum -a 256 -c "${IMG}.zst.sha256"
zstd -d "${IMG}.zst" -o "${IMG}"

# Verify the uncompressed image checksum, architecture, release-manifest.v1.json, and dm-verity integrity:
shasum -a 256 -c "${IMG}.sha256"
sbm-install media verify "${IMG}" \
  --arch "${ARCH}" \
  --sidecar "${IMG}.sha256" \
  --release-manifest release-manifest.v1.json
```

## Step 2: Identify the Removable USB Device Carefully

### On Linux

```bash
lsblk -o NAME,SIZE,TRAN,RM,MODEL,MOUNTPOINTS
```

Confirm that:
- `TRAN` is `usb`
- `RM` is `1` (removable)
- `SIZE` and `MODEL` match the physical USB drive you just plugged in
- No internal OS mountpoints (`/`, `/boot`, `/home`) appear on that disk

Unmount any auto-mounted partitions on that USB drive (replace `sdX` with your verified device):

```bash
sudo umount /dev/sdX?* 2>/dev/null || true
```

### On macOS

```bash
diskutil list external physical
```

Confirm the disk is listed under `(external, physical)` and its size/model match your USB drive. Unmount (do not eject) it (replace `N` with your verified disk number):

```bash
diskutil unmountDisk /dev/diskN
```

## Step 3: Write the Image & Sync

### On Linux

```bash
sudo dd if="${IMG}" of=/dev/sdX bs=4M status=progress conv=fsync oflag=direct
sync
```

### On macOS

Use the raw character device `/dev/rdiskN` for throughput (replace `N` with your verified external disk number):

```bash
sudo dd if="${IMG}" of=/dev/rdiskN bs=4m status=progress
sync
```

## Step 4: Post-Write Readback Verification

Re-read the exact byte count of the image from the USB device and compare its SHA-256 against `${IMG}.sha256`:

```bash
IMG_BYTES=$(wc -c < "${IMG}" | tr -d ' ')

# Linux (replace sdX):
sudo head -c "$IMG_BYTES" /dev/sdX | sha256sum

# macOS (replace N):
sudo head -c "$IMG_BYTES" /dev/rdiskN | shasum -a 256
```

Wait for the digest to match `${IMG}.sha256`, then safely eject:
- Linux: `sudo eject /dev/sdX`
- macOS: `diskutil eject /dev/diskN`

## Step 5: Booting on Physical UEFI Hardware (Important Caveats)

- **Secure Boot:** Current `0.0.1` binaries are **unsigned for production Secure Boot** (`shim` / production UEFI signing is not yet integrated; `secure_boot_production_claimed: false`). On physical UEFI machines, Secure Boot must be disabled (or custom test keys enrolled) to boot `0.0.1` USB media.
- **BitLocker:** If the target machine runs Windows with BitLocker enabled, **back up your 48-digit BitLocker Recovery Key** before entering firmware setup or changing boot settings (see [`docs/SAFETY.md`](SAFETY.md)).
- **Hardware testing status:** `0.0.1` has been verified in `sbm-lab` QEMU/OVMF VMs only. Physical hardware testing is explicitly marked **unverified** until hardware runs are recorded in `docs/evidence/`.
