# Apple Silicon installation

The future install agent does not invent a LocalPolicy writer and does not run this workflow on the development M5 Mac. Native installation is out of scope until a machine whose Asahi installer cell is `yes` is available for a deliberate test. This note is the contract that test has to meet.

## Supported hardware

Installer `yes` on the Asahi tables fetched 2026-11-26: M1, M2 except Mac Pro (2023), and M3 except M3 Ultra. Mac Pro (2023) is `WIP`. M3 Ultra, every M4 device, and every M5 device including `T8142` are `no`. The full table is `research/hardware/apple-silicon-m1-to-m5.md`.

## Prerequisites

- The Mac already has a working internal macOS installation. Asahi's FAQ requires that internal macOS for install and for later repair of m1n1.
- The owner can boot paired one-true recovery by holding the power button. The pinned asahi-installer step 2 refuses to continue from any other recovery, and it states that the macOS security level is unchanged.
- SBM reuses that installer flow for the bootstrap. It does not ship its own `bputil` or `kmutil` sequence.
- The payload that U-Boot starts is the shared aarch64 `sbm-uefi` binary, placed at `\EFI\BOOT\BOOTAA64.EFI` on the OS ESP. `sbm-uefi` does not build that binary yet.

## What the install must leave in place

- The existing macOS container and its System, Data, Preboot, Recovery, VM, Update, xART, Hardware, and Prelogin volumes.
- `iBootSystemContainer` / `iSCPreboot` and `RecoveryOSContainer`.
- Apple's LocalPolicy for the macOS volume group.
- User data.
- The ability to choose macOS again from the Apple startup picker.

`sbm-as-platform` classifies those Apple containers as `ProtectedAppleSystem`. A generic storage plan already blocks that class. Uninstall is a dedicated flow: remove the SBM ESP files and the Asahi stub through the same recovery path that created them, and leave the Apple containers. Deleting the ISC or Recovery container is a DFU restore from a second Mac, which this installer must not require.

## Recovery

- Boot the Apple startup picker and select the macOS volume. That path does not depend on SBM's ESP file.
- If the System ESP's `/m1n1/boot.bin` is wrong, repair it from the internal macOS install with Asahi's own tools. SBM does not overwrite that file from a second OS. One OS owns it.
- If the ISC or Recovery container is damaged, recovery is Apple's DFU restore from another Mac. Treat that as a failure of the safety checks, not as an SBM feature.

## External disks

An external macOS disk stays an Apple startup-disk target. An external Linux root is the Asahi layout in which one USB install may own the internal System ESP. A generic ARM64 image can be chainloaded only as an EFI binary and is not offered as a supported OS. x86 images are not native boot targets.
