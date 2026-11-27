#!/bin/sh
# Build the medium pinned by a lock file and verify the result.
#
#   scripts/build-media.sh [--arch ARCH] [--profile PROFILE] [--no-compress] LOCK OUT_DIR
#
# ARCH defaults to ${SBM_ARCH:-native} (resolves to x86_64 or aarch64 for the
# host; pass x86_64, aarch64, or experimental dualarch).
# PROFILE defaults to ${SBM_PROFILE:-offline-full} (ADR-012 preset).
#
# The output directory receives the raw image, its zstd form (unless
# --no-compress or SBM_COMPRESS=0 is set for local development), SHA-256
# sidecars, release-manifest.v1.json and build-receipt.json.
set -eu

ARCH=${SBM_ARCH:-native}
PROFILE=${SBM_PROFILE:-offline-full}
COMPRESS=${SBM_COMPRESS:-1}
LOCK=""
OUT=""

usage() {
    echo "usage: build-media.sh [--arch native|x86_64|aarch64|dualarch] [--profile offline-full] [--no-compress] LOCK OUT_DIR" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --arch)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            ARCH=$2
            shift 2
            ;;
        --arch=*)
            ARCH=${1#*=}
            shift
            ;;
        --profile)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            PROFILE=$2
            shift 2
            ;;
        --profile=*)
            PROFILE=${1#*=}
            shift
            ;;
        --no-compress)
            COMPRESS=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "unknown option: $1" >&2
            usage
            exit 2
            ;;
        *)
            if [ -z "$LOCK" ]; then
                LOCK=$1
            elif [ -z "$OUT" ]; then
                OUT=$1
            else
                echo "unexpected argument: $1" >&2
                usage
                exit 2
            fi
            shift
            ;;
    esac
done

[ -n "$LOCK" ] && [ -n "$OUT" ] || { usage; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMMIT=${SBM_RELEASE_COMMIT:-$(git -C "$ROOT" rev-parse HEAD)}

cargo build --release --locked -p sbm-install --manifest-path "$ROOT/Cargo.toml"
BIN=$ROOT/target/release/sbm-install

"$BIN" media check-lock --lock "$LOCK" --arch "$ARCH"
if [ "$COMPRESS" = "0" ]; then
    "$BIN" media build \
        --lock "$LOCK" \
        --out-dir "$OUT" \
        --arch "$ARCH" \
        --profile "$PROFILE" \
        --git-commit "$COMMIT" \
        --no-compress
else
    "$BIN" media build \
        --lock "$LOCK" \
        --out-dir "$OUT" \
        --arch "$ARCH" \
        --profile "$PROFILE" \
        --git-commit "$COMMIT"
fi
for raw in "$OUT"/*.raw; do
    name=$(basename "$raw")
    case "$name" in *-lab.raw) continue ;; esac
    "$BIN" media verify "$raw" \
        --arch "$ARCH" \
        --sidecar "$raw.sha256" \
        --release-manifest "$OUT/release-manifest.v1.json"
done
