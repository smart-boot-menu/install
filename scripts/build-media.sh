#!/bin/sh
# Build the medium pinned by a lock file and verify the result.
#
#   scripts/build-media.sh media/0.0.1-fixture.lock.toml build/out/fixture
#
# The output directory receives the raw image, its zstd form, SHA-256
# sidecars, release-manifest.json and build-receipt.json.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LOCK=${1:?usage: build-media.sh LOCK OUT_DIR}
OUT=${2:?usage: build-media.sh LOCK OUT_DIR}
COMMIT=${SBM_RELEASE_COMMIT:-$(git -C "$ROOT" rev-parse HEAD)}

cargo build --release --locked -p sbm-install --manifest-path "$ROOT/Cargo.toml"
BIN=$ROOT/target/release/sbm-install

"$BIN" media check-lock --lock "$LOCK"
"$BIN" media build --lock "$LOCK" --out-dir "$OUT" --git-commit "$COMMIT"
for raw in "$OUT"/*.raw; do
    name=$(basename "$raw")
    case "$name" in *-lab.raw) continue ;; esac
    "$BIN" media verify "$raw" \
        --sidecar "$raw.sha256" \
        --release-manifest "$OUT/release-manifest.json"
done
