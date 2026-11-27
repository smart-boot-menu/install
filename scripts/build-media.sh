#!/bin/sh
# Build the medium pinned by a lock file and verify the result.
#
#   scripts/build-media.sh [--no-compress] LOCK OUT_DIR
#
# The output directory receives the raw image, its zstd form (unless
# --no-compress or SBM_COMPRESS=0 is set for local development), SHA-256
# sidecars, release-manifest.json and build-receipt.json.
set -eu

COMPRESS=${SBM_COMPRESS:-1}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-compress) COMPRESS=0; shift ;;
        -h|--help)
            echo "usage: build-media.sh [--no-compress] LOCK OUT_DIR" >&2
            exit 0
            ;;
        -*)
            echo "unknown option: $1" >&2
            echo "usage: build-media.sh [--no-compress] LOCK OUT_DIR" >&2
            exit 2
            ;;
        *) break ;;
    esac
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LOCK=${1:?usage: build-media.sh [--no-compress] LOCK OUT_DIR}
OUT=${2:?usage: build-media.sh [--no-compress] LOCK OUT_DIR}
COMMIT=${SBM_RELEASE_COMMIT:-$(git -C "$ROOT" rev-parse HEAD)}

cargo build --release --locked -p sbm-install --manifest-path "$ROOT/Cargo.toml"
BIN=$ROOT/target/release/sbm-install

"$BIN" media check-lock --lock "$LOCK"
if [ "$COMPRESS" = "0" ]; then
    "$BIN" media build --lock "$LOCK" --out-dir "$OUT" --git-commit "$COMMIT" --no-compress
else
    "$BIN" media build --lock "$LOCK" --out-dir "$OUT" --git-commit "$COMMIT"
fi
for raw in "$OUT"/*.raw; do
    name=$(basename "$raw")
    case "$name" in *-lab.raw) continue ;; esac
    "$BIN" media verify "$raw" \
        --sidecar "$raw.sha256" \
        --release-manifest "$OUT/release-manifest.json"
done
