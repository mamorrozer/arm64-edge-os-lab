#!/usr/bin/env bash
# build_arm64_rootfs.sh — Build baseline (insecure) & hardened minimal ARM64 ext4 rootfs,
# audit both via debugfs (audit_ext4.py), and run a live log rotation check.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
eval "$(bash "$REPO_ROOT/scripts/detect_env.sh")"

CROSS_DIR=""
OUT_DIR=""
VERSION="v1.0.0"
SLOT_NAME="A"
INJECT_FAIL_BOOT=0
OUT_JSON=""

while [ $# -gt 0 ]; do
    case "$1" in
        --cross-dir) CROSS_DIR="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --slot-name) SLOT_NAME="$2"; shift 2 ;;
        --inject-fail-boot) INJECT_FAIL_BOOT=1; shift ;;
        --out-json) OUT_JSON="$2"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [ -z "$CROSS_DIR" ] || [ -z "$OUT_DIR" ]; then
    echo "Usage: $0 --cross-dir <dir> --out-dir <dir> [--version v1.0.0] [--slot-name A] [--inject-fail-boot] [--out-json <path>]" >&2
    exit 2
fi

if [ -z "$ARM64_BASE_ROOTFS" ] || [ ! -d "$ARM64_BASE_ROOTFS" ]; then
    echo "ERROR: ARM64_BASE_ROOTFS not found ($ARM64_BASE_ROOTFS)" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
BASE_STAGE="$OUT_DIR/stage_baseline"
HARD_STAGE="$OUT_DIR/stage_hardened"
BASE_IMG="$OUT_DIR/rootfs_baseline.ext4"
HARD_IMG="$OUT_DIR/rootfs_hardened.ext4"

rm -rf "$BASE_STAGE" "$HARD_STAGE"
cp -a "$ARM64_BASE_ROOTFS" "$BASE_STAGE"

# Trim unused EL01/EL02 demo binaries & heavy libraries to keep rootfs minimal
rm -f "$BASE_STAGE/THIS_IS_NOT_YOUR_ROOT_FILESYSTEM"
rm -f "$BASE_STAGE/usr/bin/el01_"* "$BASE_STAGE/usr/sbin/el02-device-agent"
rm -f "$BASE_STAGE/etc/init.d/S50el02-device-agent"
rm -f "$BASE_STAGE/usr/lib/libopen62541"* "$BASE_STAGE/usr/lib/libmodbus"*

# Install cross-compiled ARM64 binaries
install -m 0755 "$CROSS_DIR/bin/ega-gateway" "$BASE_STAGE/usr/bin/ega-gateway"
install -m 0755 "$CROSS_DIR/bin/ota-ctl" "$BASE_STAGE/usr/bin/ota-ctl"
install -m 0755 "$CROSS_DIR/bin/mini-strace" "$BASE_STAGE/usr/bin/mini-strace"

# Create baseline (unhardened) wrapper & fstab & setuid busybox
cat <<'EOF' > "$BASE_STAGE/usr/bin/el03-runtime-service"
#!/bin/sh
/usr/bin/ega-gateway serve --listen 0.0.0.0:18080 --state-file /var/lib/state.bin >> /var/log/gateway.log 2>&1
EOF
chmod 0755 "$BASE_STAGE/usr/bin/el03-runtime-service"
chmod 0700 "$BASE_STAGE/root"
chmod 0600 "$BASE_STAGE/etc/shadow"

# Build 28 MiB baseline ext4 and set setuid 04755 on /bin/busybox
rm -f "$BASE_IMG"
truncate -s 20M "$BASE_IMG"
/usr/sbin/mke2fs -q -t ext4 -L ROOTFS_BASE -d "$BASE_STAGE" -F "$BASE_IMG"
/usr/sbin/debugfs -w -R "sif /bin/busybox mode 0104755" "$BASE_IMG" >/dev/null 2>&1
/usr/sbin/e2fsck -fn "$BASE_IMG" >/dev/null 2>&1

set +e
python3 "$REPO_ROOT/rootfs/audit_ext4.py" --image "$BASE_IMG" --out "$OUT_DIR/audit_baseline.json"
BASE_RC=$?
set -e
if [ "$BASE_RC" -eq 0 ]; then
    echo "ERROR: baseline image unexpectedly passed audit" >&2
    exit 1
fi

# Build hardened stage from baseline
cp -a "$BASE_STAGE" "$HARD_STAGE"

# 1) Real SHA-512 root password hash in /etc/shadow (mode 0600)
python3 - <<'PY' "$HARD_STAGE/etc/shadow"
import crypt, sys
shadow_path = sys.argv[1]
pw_hash = crypt.crypt("Arm64Edge!2026", crypt.mksalt(crypt.METHOD_SHA512))
with open(shadow_path, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(f"root:{pw_hash}:19000:0:99999:7:::\n")
    fh.write("daemon:*:19000:0:99999:7:::\n")
    fh.write("bin:*:19000:0:99999:7:::\n")
    fh.write("sys:*:19000:0:99999:7:::\n")
    fh.write("nobody:*:19000:0:99999:7:::\n")
PY
chmod 0600 "$HARD_STAGE/etc/shadow"

# 2) Harden /etc/passwd: only root has UID 0, all non-root accounts use /bin/false
cat <<'EOF' > "$HARD_STAGE/etc/passwd"
root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/bin/false
bin:x:2:2:bin:/bin:/bin/false
sys:x:3:3:sys:/dev:/bin/false
nobody:x:65534:65534:nobody:/home:/bin/false
EOF
chmod 0644 "$HARD_STAGE/etc/passwd"

# 3) Apply hardened overlay files
cp "$REPO_ROOT/guest/overlay/etc/inittab" "$HARD_STAGE/etc/inittab"
cp "$REPO_ROOT/guest/overlay/etc/fstab" "$HARD_STAGE/etc/fstab"
cp "$REPO_ROOT/guest/overlay/etc/hostname" "$HARD_STAGE/etc/hostname"
cp "$REPO_ROOT/guest/overlay/etc/issue" "$HARD_STAGE/etc/issue"
cp "$REPO_ROOT/guest/overlay/etc/init.d/S05mounts" "$HARD_STAGE/etc/init.d/S05mounts"
cp "$REPO_ROOT/guest/overlay/etc/init.d/S90ota-health" "$HARD_STAGE/etc/init.d/S90ota-health"
cp "$REPO_ROOT/guest/overlay/usr/bin/el03-runtime-service" "$HARD_STAGE/usr/bin/el03-runtime-service"

chmod 0644 "$HARD_STAGE/etc/inittab" "$HARD_STAGE/etc/fstab" "$HARD_STAGE/etc/hostname" "$HARD_STAGE/etc/issue"
chmod 0755 "$HARD_STAGE/etc/init.d/S05mounts" "$HARD_STAGE/etc/init.d/S90ota-health" "$HARD_STAGE/usr/bin/el03-runtime-service"
chmod 0755 "$HARD_STAGE/bin/busybox"
chmod 0700 "$HARD_STAGE/root"

# 4) Slot metadata, mountpoints, and OTA HMAC verification key
mkdir -p "$HARD_STAGE/mnt/bootctrl" "$HARD_STAGE/bootstate" "$HARD_STAGE/data" "$HARD_STAGE/etc/ota"
chmod 0755 "$HARD_STAGE/mnt" "$HARD_STAGE/mnt/bootctrl" "$HARD_STAGE/bootstate" "$HARD_STAGE/data"
chmod 0700 "$HARD_STAGE/etc/ota"

printf "ARM64_EDGE_LAB_HMAC_KEY_2026\n" > "$HARD_STAGE/etc/ota/ota.key"
chmod 0600 "$HARD_STAGE/etc/ota/ota.key"

cat <<EOF > "$HARD_STAGE/etc/os-slot-release"
SLOT_NAME=$SLOT_NAME
SLOT_VERSION=$VERSION
EOF
chmod 0644 "$HARD_STAGE/etc/os-slot-release"

if [ "$INJECT_FAIL_BOOT" -eq 1 ]; then
    printf "INJECTED_BAD_SLOT_MARKER\n" > "$HARD_STAGE/etc/ega_fail_boot"
    chmod 0644 "$HARD_STAGE/etc/ega_fail_boot"
fi

# Strip any world-writable regular files in system dirs
find "$HARD_STAGE/etc" "$HARD_STAGE/bin" "$HARD_STAGE/sbin" "$HARD_STAGE/usr/bin" -type f -perm -0002 -exec chmod o-w {} +

# 5) Build 28 MiB hardened ext4 image, fsck, and audit (must pass 7/7)
rm -f "$HARD_IMG"
truncate -s 20M "$HARD_IMG"
/usr/sbin/mke2fs -q -t ext4 -L "ROOTFS_${SLOT_NAME}" -d "$HARD_STAGE" -F "$HARD_IMG"
/usr/sbin/e2fsck -fn "$HARD_IMG" >/dev/null 2>&1
python3 "$REPO_ROOT/rootfs/audit_ext4.py" --image "$HARD_IMG" --out "$OUT_DIR/audit_hardened.json"

# 6) Live log rotation test
ROT_DIR="$OUT_DIR/rot_test"
rm -rf "$ROT_DIR"
mkdir -p "$ROT_DIR"
cat <<'EOF' > "$ROT_DIR/mock_app.sh"
#!/bin/sh
python3 -c "print('X' * 1500)"
EOF
chmod 0755 "$ROT_DIR/mock_app.sh"

EL03_APP="$ROT_DIR/mock_app.sh" \
EL03_PIDFILE="$ROT_DIR/app.pid" \
EL03_LOG="$ROT_DIR/service.log" \
EL03_STATE_FILE="$ROT_DIR/state.bin" \
EL03_LOG_MAX_BYTES=1024 \
    sh "$HARD_STAGE/usr/bin/el03-runtime-service" foreground

EL03_APP="$ROT_DIR/mock_app.sh" \
EL03_PIDFILE="$ROT_DIR/app.pid" \
EL03_LOG="$ROT_DIR/service.log" \
EL03_STATE_FILE="$ROT_DIR/state.bin" \
EL03_LOG_MAX_BYTES=1024 \
    sh "$HARD_STAGE/usr/bin/el03-runtime-service" foreground

ROT_SIZE=$(wc -c < "$ROT_DIR/service.log.1")
CUR_SIZE=$(wc -c < "$ROT_DIR/service.log")

python3 - <<'PY' "$OUT_DIR/audit_baseline.json" "$OUT_DIR/audit_hardened.json" "$ROT_SIZE" "$CUR_SIZE" "${OUT_JSON:-$OUT_DIR/hardening.json}"
import json, os, sys

base = json.load(open(sys.argv[1], encoding="utf-8"))
hard = json.load(open(sys.argv[2], encoding="utf-8"))
rot_sz, cur_sz = int(sys.argv[3]), int(sys.argv[4])
out_path = sys.argv[5]

verdict = "pass" if (base["findings_count"] >= 5 and hard["findings_count"] == 0 and rot_sz >= 1024) else "fail"
report = {
    "schema": "arm64_lab.hardening/1",
    "verdict": verdict,
    "baseline_audit": base,
    "hardened_audit": hard,
    "live_log_rotation": {
        "pass": rot_sz >= 1024 and cur_sz >= 1024,
        "rotated_log_bytes": rot_sz,
        "current_log_bytes": cur_sz,
    },
}
os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(report, fh, indent=2)
print(
    f"hardening: verdict={verdict} "
    f"baseline_findings={base['findings_count']}/{base['total_rules']} "
    f"hardened_findings={hard['findings_count']}/{hard['total_rules']} "
    f"log_rotation_pass={report['live_log_rotation']['pass']}"
)
sys.exit(0 if verdict == "pass" else 1)
PY
