#!/usr/bin/env bash
# launch_qemu.sh — Single-command interactive ARM64 QEMU launcher.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
eval "$(bash "$REPO_ROOT/scripts/detect_env.sh")"

DISK_IMG="${1:-}"
HOST_PORT="${2:-18080}"
GDB_ARGS=""

if [ -z "$DISK_IMG" ] || [ ! -f "$DISK_IMG" ]; then
    echo "Usage: $0 <disk.img> [host_http_port] [--gdb <port>]" >&2
    exit 1
fi
if [ "${3:-}" = "--gdb" ] && [ -n "${4:-}" ]; then
    GDB_ARGS="-gdb tcp:127.0.0.1:${4}"
fi

exec "$ARM64_QEMU" \
    -machine virt \
    -cpu cortex-a53 \
    -smp 1 \
    -m 512M \
    -accel tcg,thread=single \
    -kernel "$ARM64_KERNEL_IMAGE" \
    -append "rootwait root=/dev/vda1 rw console=ttyAMA0,115200 init=/sbin/bootselect" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:18080" \
    -device virtio-net-device,netdev=net0 \
    -drive "if=none,id=drv0,file=${DISK_IMG},format=raw" \
    -device virtio-blk-device,drive=drv0 \
    -nographic \
    $GDB_ARGS
