#!/usr/bin/env bash
# build_cross_arm64.sh — Cross-compile ARM64 guest binaries with debug sidecars.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
eval "$(bash "$SCRIPT_DIR/detect_env.sh")"

OUT_DIR="${1:-/tmp/arm64-edge-os-lab-cross}"
OUT_JSON="${2:-$OUT_DIR/cross_build.json}"

if [ -z "$ARM64_CC" ] || [ ! -x "$ARM64_CC" ]; then
    echo "ERROR: ARM64 cross-compiler not found (ARM64_CC=$ARM64_CC)" >&2
    exit 1
fi

mkdir -p "$OUT_DIR/bin" "$OUT_DIR/debug"

CFLAGS_COMMON="-std=c11 -O2 -g -fno-omit-frame-pointer -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE"

echo "[cross] CC=$ARM64_CC"

# 1) ega-gateway (dynamic, debug sidecar + stripped target binary)
"$ARM64_CC" $CFLAGS_COMMON \
    -I"$REPO_ROOT/gateway/include" \
    "$REPO_ROOT/gateway/src/main.c" \
    "$REPO_ROOT/gateway/src/metrics.c" \
    "$REPO_ROOT/gateway/src/modbus_rtu.c" \
    "$REPO_ROOT/gateway/src/transport_posix.c" \
    "$REPO_ROOT/gateway/src/rtu_bus.c" \
    "$REPO_ROOT/gateway/src/runtime.c" \
    "$REPO_ROOT/gateway/src/scheduler.c" \
    -o "$OUT_DIR/debug/ega-gateway.debug"

cp "$OUT_DIR/debug/ega-gateway.debug" "$OUT_DIR/bin/ega-gateway"
"$ARM64_STRIP" "$OUT_DIR/bin/ega-gateway"

# 2) ota-ctl
"$ARM64_CC" $CFLAGS_COMMON \
    -I"$REPO_ROOT/guest/ota" \
    "$REPO_ROOT/guest/ota/ota_ctl.c" \
    "$REPO_ROOT/guest/ota/crypto_sha256.c" \
    -o "$OUT_DIR/debug/ota-ctl.debug"

cp "$OUT_DIR/debug/ota-ctl.debug" "$OUT_DIR/bin/ota-ctl"
"$ARM64_STRIP" "$OUT_DIR/bin/ota-ctl"

# 3) bootselect (try -static first, fallback to dynamic if static libc unavailable)
BOOTSELECT_STATIC=true
if ! "$ARM64_CC" $CFLAGS_COMMON -static \
    "$REPO_ROOT/guest/bootselect/bootselect.c" \
    -o "$OUT_DIR/debug/bootselect.debug" 2>/dev/null; then
    BOOTSELECT_STATIC=false
    "$ARM64_CC" $CFLAGS_COMMON \
        "$REPO_ROOT/guest/bootselect/bootselect.c" \
        -o "$OUT_DIR/debug/bootselect.debug"
fi
cp "$OUT_DIR/debug/bootselect.debug" "$OUT_DIR/bin/bootselect"
"$ARM64_STRIP" "$OUT_DIR/bin/bootselect"

# 4) mini-strace
"$ARM64_CC" $CFLAGS_COMMON \
    "$REPO_ROOT/guest/tools/mini-strace.c" \
    -o "$OUT_DIR/debug/mini-strace.debug"

cp "$OUT_DIR/debug/mini-strace.debug" "$OUT_DIR/bin/mini-strace"
"$ARM64_STRIP" "$OUT_DIR/bin/mini-strace"

# Verify ELF machine = AArch64 and write JSON metadata
python3 - <<'PY' "$OUT_DIR" "$OUT_JSON" "$ARM64_CC" "$ARM64_READELF" "$BOOTSELECT_STATIC"
import hashlib, json, os, subprocess, sys

out_dir, out_json, cc, readelf, bs_static = sys.argv[1:6]
bins = ["ega-gateway", "ota-ctl", "bootselect", "mini-strace"]
artifacts = {}
all_aarch64 = True

for name in bins:
    p = os.path.join(out_dir, "bin", name)
    hdr = subprocess.check_output([readelf, "-h", p], text=True)
    is_a64 = ("ELF64" in hdr) and ("AArch64" in hdr)
    if not is_a64:
        all_aarch64 = False
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    artifacts[name] = {
        "path": p,
        "debug_path": os.path.join(out_dir, "debug", f"{name}.debug"),
        "size_bytes": os.path.getsize(p),
        "sha256": h,
        "elf_aarch64": is_a64,
    }

cc_ver = subprocess.check_output([cc, "--version"], text=True).splitlines()[0]
report = {
    "schema": "arm64_lab.cross_build/1",
    "verdict": "pass" if all_aarch64 else "fail",
    "compiler": cc_ver,
    "bootselect_static": (bs_static == "true"),
    "artifacts": artifacts,
}
os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
with open(out_json, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(report, fh, indent=2)
print(f"cross_build: verdict={report['verdict']} binaries={len(artifacts)} bootselect_static={report['bootselect_static']}")
sys.exit(0 if all_aarch64 else 1)
PY
