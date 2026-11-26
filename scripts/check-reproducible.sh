#!/bin/sh
# Build the medium pinned by a lock twice, into two fresh directories, and
# require every output (raw, zst, sidecars, manifest, receipt) to be
# byte-identical.
#
#   scripts/check-reproducible.sh media/0.0.1-fixture.lock.toml
#
# Scratch goes to build/repro/ inside the repository.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LOCK=${1:?usage: check-reproducible.sh LOCK}
COMMIT=${SBM_RELEASE_COMMIT:-$(git -C "$ROOT" rev-parse HEAD)}
WORK=$ROOT/build/repro

cargo build --release --locked -p sbm-install --manifest-path "$ROOT/Cargo.toml"
BIN=$ROOT/target/release/sbm-install

rm -rf "$WORK"
mkdir -p "$WORK"
for run in a b; do
    "$BIN" media build --lock "$LOCK" --out-dir "$WORK/$run" --git-commit "$COMMIT" >/dev/null
done

status=0
for file in "$WORK"/a/*; do
    name=$(basename "$file")
    a=$(shasum -a 256 "$file" | cut -d' ' -f1)
    if [ ! -f "$WORK/b/$name" ]; then
        echo "MISSING  $name" >&2
        status=1
        continue
    fi
    b=$(shasum -a 256 "$WORK/b/$name" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then
        echo "same     $a  $name"
    else
        echo "DIFFERS  $name: $a vs $b" >&2
        status=1
    fi
done
if [ "$(ls "$WORK/a" | wc -l)" != "$(ls "$WORK/b" | wc -l)" ]; then
    echo "output sets differ" >&2
    status=1
fi
[ "$status" = 0 ] && echo "reproducible: every output is byte-identical across two builds"
exit "$status"
