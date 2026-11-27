#!/bin/sh
# Build the medium pinned by a lock twice, into two fresh directories, and
# require every output (raw, zst, sidecars, release-manifest.v1.json,
# build-receipt.json) to be byte-identical.
#
#   scripts/check-reproducible.sh [--arch ARCH] [--profile PROFILE] [--keep] [--no-compress] LOCK
#
# ARCH defaults to ${SBM_ARCH:-native} (x86_64, aarch64, or experimental dualarch).
# PROFILE defaults to ${SBM_PROFILE:-offline-full} (ADR-012 preset).
#
# By default, run A's large disk images (.raw / .raw.zst) are hashed and
# removed before run B starts, and run B's large disk images are removed
# after verification passes. This preserves byte-for-byte reproducibility
# verification while halving peak disk usage and retaining only compact
# manifests, sidecars, receipts, and build/repro/repro-report.json.
# Pass --keep (or SBM_REPRO_KEEP=1) to retain both full output sets.
set -eu

ARCH=${SBM_ARCH:-native}
PROFILE=${SBM_PROFILE:-offline-full}
KEEP=${SBM_REPRO_KEEP:-0}
COMPRESS=${SBM_COMPRESS:-1}
LOCK=""

usage() {
    echo "usage: check-reproducible.sh [--arch native|x86_64|aarch64|dualarch] [--profile offline-full] [--keep] [--no-compress] LOCK" >&2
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
        --keep)
            KEEP=1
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
            if [ -n "$LOCK" ]; then
                echo "unexpected argument: $1" >&2
                exit 2
            fi
            LOCK=$1
            shift
            ;;
    esac
done

[ -n "$LOCK" ] || { usage; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMMIT=${SBM_RELEASE_COMMIT:-$(git -C "$ROOT" rev-parse HEAD)}
WORK=$ROOT/build/repro

cargo build --release --locked -p sbm-install --manifest-path "$ROOT/Cargo.toml"
BIN=$ROOT/target/release/sbm-install

build_one() {
    out_dir=$1
    if [ "$COMPRESS" = "0" ]; then
        "$BIN" media build \
            --lock "$LOCK" \
            --out-dir "$out_dir" \
            --arch "$ARCH" \
            --profile "$PROFILE" \
            --git-commit "$COMMIT" \
            --no-compress >/dev/null
    else
        "$BIN" media build \
            --lock "$LOCK" \
            --out-dir "$out_dir" \
            --arch "$ARCH" \
            --profile "$PROFILE" \
            --git-commit "$COMMIT" >/dev/null
    fi
}

hash_dir() {
    dir=$1
    out_manifest=$2
    : >"$out_manifest"
    for file in "$dir"/*; do
        [ -f "$file" ] || continue
        name=$(basename "$file")
        sha=$(shasum -a 256 "$file" | cut -d' ' -f1)
        size=$(wc -c <"$file" | tr -d ' ')
        printf '%s %s %s\n' "$sha" "$size" "$name" >>"$out_manifest"
    done
    LC_ALL=C sort -k3 "$out_manifest" -o "$out_manifest"
}

prune_large_images() {
    dir=$1
    rm -f "$dir"/*.raw "$dir"/*.raw.zst
}

rm -rf "$WORK"
mkdir -p "$WORK"

build_one "$WORK/a"
hash_dir "$WORK/a" "$WORK/run-a.sha256"
if [ "$KEEP" != "1" ]; then
    prune_large_images "$WORK/a"
fi

build_one "$WORK/b"
hash_dir "$WORK/b" "$WORK/run-b.sha256"

status=0
while IFS=' ' read -r sha_a size_a name; do
    [ -n "$name" ] || continue
    line_b=$(awk -v n="$name" '$3 == n { print $1 " " $2; exit }' "$WORK/run-b.sha256")
    if [ -z "$line_b" ]; then
        echo "MISSING  $name" >&2
        status=1
        continue
    fi
    sha_b=$(printf '%s' "$line_b" | cut -d' ' -f1)
    if [ "$sha_a" = "$sha_b" ]; then
        echo "same     $sha_a  $name ($size_a bytes)"
    else
        echo "DIFFERS  $name: $sha_a vs $sha_b" >&2
        status=1
    fi
done <"$WORK/run-a.sha256"

count_a=$(wc -l <"$WORK/run-a.sha256" | tr -d ' ')
count_b=$(wc -l <"$WORK/run-b.sha256" | tr -d ' ')
if [ "$count_a" != "$count_b" ]; then
    echo "output sets differ ($count_a vs $count_b files)" >&2
    status=1
fi

python3 - "$LOCK" "$COMMIT" "$ARCH" "$PROFILE" "$COMPRESS" "$status" "$WORK/run-a.sha256" "$WORK/run-b.sha256" "$WORK/repro-report.json" <<'PY'
import json, pathlib, sys
lock, commit, arch, profile, compress, status, fa, fb, out = sys.argv[1:]
def parse(path):
    entries = {}
    for line in pathlib.Path(path).read_text().splitlines():
        if not line.strip():
            continue
        sha, size, name = line.split(" ", 2)
        entries[name] = {"sha256": sha, "size_bytes": int(size)}
    return entries
a = parse(fa)
b = parse(fb)
report = {
    "lock": lock,
    "git_commit": commit,
    "arch": arch,
    "profile": profile,
    "compressed": compress != "0",
    "reproducible": status == "0",
    "files": {
        name: {
            "run_a": a.get(name),
            "run_b": b.get(name),
            "identical": a.get(name) == b.get(name),
        }
        for name in sorted(set(a) | set(b))
    },
}
pathlib.Path(out).write_text(json.dumps(report, indent=2) + "\n")
PY

if [ "$status" = 0 ]; then
    if [ "$KEEP" != "1" ]; then
        prune_large_images "$WORK/b"
    fi
    echo "reproducible: every output is byte-identical across two builds (report: $WORK/repro-report.json)"
fi
exit "$status"
