#!/usr/bin/env bash
# build_ab_disk.sh — Assemble a 112 MiB 4-partition GPT virtual disk:
#   p1 (8 MiB, BOOTCTRL): Stage-1 bootselect + /bootstate/boot_env.kv
#   p2 (20 MiB, ROOTFS_A): Slot A hardened ext4
#   p3 (20 MiB, ROOTFS_B): Slot B hardened ext4
#   p4 (56 MiB, DATA):     Persistent /data ext4
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
eval "$(bash "$REPO_ROOT/scripts/detect_env.sh")"

CROSS_DIR=""
SLOT_A_IMG=""
SLOT_B_IMG=""
OUT_DISK=""
WORK_DIR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --cross-dir) CROSS_DIR="$2"; shift 2 ;;
        --slot-a) SLOT_A_IMG="$2"; shift 2 ;;
        --slot-b) SLOT_B_IMG="$2"; shift 2 ;;
        --out-disk) OUT_DISK="$2"; shift 2 ;;
        --work-dir) WORK_DIR="$2"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [ -z "$CROSS_DIR" ] || [ -z "$SLOT_A_IMG" ] || [ -z "$OUT_DISK" ]; then
    echo "Usage: $0 --cross-dir <dir> --slot-a <ext4> [--slot-b <ext4>] --out-disk <disk.img> [--work-dir <dir>]" >&2
    exit 2
fi

SLOT_B_IMG="${SLOT_B_IMG:-$SLOT_A_IMG}"
WORK_DIR="${WORK_DIR:-$(dirname "$OUT_DISK")/disk_work}"
mkdir -p "$WORK_DIR"

# 1) Build p1 BOOTCTRL (8 MiB ext4)
BOOTCTRL_STAGE="$WORK_DIR/bootctrl_stage"
BOOTCTRL_IMG="$WORK_DIR/bootctrl.ext4"
rm -rf "$BOOTCTRL_STAGE" "$BOOTCTRL_IMG"
mkdir -p "$BOOTCTRL_STAGE/sbin" "$BOOTCTRL_STAGE/bootstate" "$BOOTCTRL_STAGE/mnt/newroot" \
         "$BOOTCTRL_STAGE/proc" "$BOOTCTRL_STAGE/sys" "$BOOTCTRL_STAGE/dev"
install -m 0755 "$CROSS_DIR/bin/bootselect" "$BOOTCTRL_STAGE/sbin/bootselect"

# If bootselect is dynamically linked, copy ld-linux-aarch64 & libc.so.6 onto p1
if ! file "$CROSS_DIR/bin/bootselect" | grep -q "statically linked"; then
    mkdir -p "$BOOTCTRL_STAGE/lib"
    cp -a "$ARM64_BASE_ROOTFS/lib/ld-linux-aarch64.so.1" "$BOOTCTRL_STAGE/lib/"
    cp -a "$ARM64_BASE_ROOTFS/lib/libc.so.6" "$BOOTCTRL_STAGE/lib/"
fi

cat <<'EOF' > "$BOOTCTRL_STAGE/bootstate/boot_env.kv"
active_slot=A
pending_slot=none
fallback_slot=A
attempts_left=0
committed_version=v1.0.0
pending_version=none
boot_count=0
rollback_count=0
last_event=init
EOF
chmod 0644 "$BOOTCTRL_STAGE/bootstate/boot_env.kv"

truncate -s 8M "$BOOTCTRL_IMG"
/usr/sbin/mke2fs -q -t ext4 -L BOOTCTRL -d "$BOOTCTRL_STAGE" -F "$BOOTCTRL_IMG"
/usr/sbin/e2fsck -fn "$BOOTCTRL_IMG" >/dev/null 2>&1

# 2) Build p4 DATA (56 MiB ext4)
DATA_STAGE="$WORK_DIR/data_stage"
DATA_IMG="$WORK_DIR/data.ext4"
rm -rf "$DATA_STAGE" "$DATA_IMG"
mkdir -p "$DATA_STAGE/gateway" "$DATA_STAGE/ota" "$DATA_STAGE/cores" "$DATA_STAGE/observability" "$DATA_STAGE/log"
truncate -s 56M "$DATA_IMG"
/usr/sbin/mke2fs -q -t ext4 -L DATA -d "$DATA_STAGE" -F "$DATA_IMG"
/usr/sbin/e2fsck -fn "$DATA_IMG" >/dev/null 2>&1

# 3) Prepare Slot B copy with SLOT_NAME=B if SLOT_B_IMG == SLOT_A_IMG
SLOT_B_FINAL="$WORK_DIR/slot_b.ext4"
cp "$SLOT_B_IMG" "$SLOT_B_FINAL"
if [ "$SLOT_B_IMG" = "$SLOT_A_IMG" ]; then
    cat <<'EOF' > "$WORK_DIR/os-slot-release.b"
SLOT_NAME=B
SLOT_VERSION=v1.0.0
EOF
    /usr/sbin/debugfs -w -R "rm /etc/os-slot-release" "$SLOT_B_FINAL" >/dev/null 2>&1 || true
    /usr/sbin/debugfs -w -R "write $WORK_DIR/os-slot-release.b /etc/os-slot-release" "$SLOT_B_FINAL" >/dev/null 2>&1
    /usr/sbin/debugfs -w -R "sif /etc/os-slot-release mode 0100644" "$SLOT_B_FINAL" >/dev/null 2>&1
fi

# 4) Assemble 112 MiB GPT disk
rm -f "$OUT_DISK"
truncate -s 112M "$OUT_DISK"

/usr/sbin/sfdisk "$OUT_DISK" >/dev/null <<'EOF'
label: gpt
unit: sectors
first-lba: 2048

start=2048,   size=16384,  name="BOOTCTRL"
start=18432,  size=40960,  name="ROOTFS_A"
start=59392,  size=40960,  name="ROOTFS_B"
start=100352, size=114688, name="DATA"
EOF

dd if="$BOOTCTRL_IMG" of="$OUT_DISK" bs=512 seek=2048   conv=notrunc status=none
dd if="$SLOT_A_IMG"   of="$OUT_DISK" bs=512 seek=18432  conv=notrunc status=none
dd if="$SLOT_B_FINAL" of="$OUT_DISK" bs=512 seek=59392  conv=notrunc status=none
dd if="$DATA_IMG"     of="$OUT_DISK" bs=512 seek=100352 conv=notrunc status=none

/usr/sbin/sfdisk -l "$OUT_DISK" | grep -E "Disk|p1|p2|p3|p4|BOOTCTRL|ROOTFS|DATA" || true
echo "ab_disk: built $OUT_DISK (112 MiB, 4 GPT partitions)"
