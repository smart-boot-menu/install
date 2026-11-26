#!/bin/sh
# Extract the pinned sbm-uefi binaries into build/inputs/ and generate the
# labelled fixture Core disks. Reads committed git objects only, so local
# uncommitted rebuilds in a sibling checkout can never leak into media.
#
# Environment:
#   SBM_UEFI_REPO  sbm-uefi checkout (default: ../sbm-uefi next to this repo)
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
UEFI_REPO=${SBM_UEFI_REPO:-$ROOT/../sbm-uefi}
UEFI_REV=52657522ac734c2aec064130f0a91fcbe79b8b51
IN=$ROOT/build/inputs

if ! git -C "$UEFI_REPO" cat-file -e "$UEFI_REV^{commit}" 2>/dev/null; then
    echo "sbm-uefi $UEFI_REV not found in $UEFI_REPO" >&2
    echo "clone https://github.com/smart-boot-menu/sbm-uefi there or set SBM_UEFI_REPO" >&2
    exit 1
fi

mkdir -p "$IN"
for arch in x86_64 aarch64; do
    git -C "$UEFI_REPO" show "$UEFI_REV:artifacts/sbm-$arch.efi" >"$IN/sbm-uefi-$arch.efi"
    git -C "$UEFI_REPO" show "$UEFI_REV:artifacts/sbm-fixture-$arch.efi" >"$IN/sbm-uefi-fixture-$arch.efi"
done

cargo build --release --locked -p sbm-install --manifest-path "$ROOT/Cargo.toml"
BIN=$ROOT/target/release/sbm-install
for arch in x86_64 aarch64; do
    "$BIN" media fixture-core --arch "$arch" \
        --base-efi "$IN/sbm-uefi-fixture-$arch.efi" \
        --out "$IN/core-fixture-$arch.raw" >"$IN/core-fixture-$arch.json"
done
cd "$ROOT"
shasum -a 256 build/inputs/*.efi build/inputs/*.raw
