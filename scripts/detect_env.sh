#!/usr/bin/env bash
# detect_env.sh — Auto-detect ARM64 cross-toolchain, QEMU, kernel, and base rootfs.
# Prints shell export lines when sourced or executed.
set -euo pipefail

B04_HOST="/home/ongsong/b04-isolated/output-busybox/host/bin"
B04_IMG="/home/ongsong/b04-isolated/output-busybox/images"
B04_LINUX="/home/ongsong/b04-isolated/output-busybox/build/linux-6.12.27"
B04_TARGET="/home/ongsong/b04-isolated/output-busybox/target"
CANDIDATE_IMG="/mnt/d/AI/AI_LABS/el01-el02-arm64-qemu-02-candidate/output/base/images"

pick_tool() {
    for c in "$@"; do
        if [ -x "$c" ]; then
            echo "$c"
            return 0
        fi
        if command -v "$c" >/dev/null 2>&1; then
            command -v "$c"
            return 0
        fi
    done
    echo ""
    return 0
}

ARM64_CC="$(pick_tool "$B04_HOST/aarch64-buildroot-linux-gnu-gcc" "aarch64-linux-gnu-gcc")"
ARM64_STRIP="$(pick_tool "$B04_HOST/aarch64-buildroot-linux-gnu-strip" "aarch64-linux-gnu-strip")"
ARM64_OBJDUMP="$(pick_tool "$B04_HOST/aarch64-buildroot-linux-gnu-objdump" "aarch64-linux-gnu-objdump")"
ARM64_READELF="$(pick_tool "$B04_HOST/aarch64-buildroot-linux-gnu-readelf" "aarch64-linux-gnu-readelf")"
ARM64_ADDR2LINE="$(pick_tool "$B04_HOST/aarch64-buildroot-linux-gnu-addr2line" "aarch64-linux-gnu-addr2line")"
ARM64_QEMU="$(pick_tool "$B04_HOST/qemu-system-aarch64" "/usr/bin/qemu-system-aarch64" "qemu-system-aarch64")"

ARM64_KERNEL_IMAGE=""
if [ -f "$B04_IMG/Image" ]; then
    ARM64_KERNEL_IMAGE="$B04_IMG/Image"
elif [ -f "$CANDIDATE_IMG/Image" ]; then
    ARM64_KERNEL_IMAGE="$CANDIDATE_IMG/Image"
fi

ARM64_VMLINUX=""
if [ -f "$B04_LINUX/vmlinux" ]; then
    ARM64_VMLINUX="$B04_LINUX/vmlinux"
fi

ARM64_SYSTEM_MAP=""
if [ -f "$B04_LINUX/System.map" ]; then
    ARM64_SYSTEM_MAP="$B04_LINUX/System.map"
fi

ARM64_BASE_ROOTFS=""
if [ -d "$B04_TARGET" ]; then
    ARM64_BASE_ROOTFS="$B04_TARGET"
fi

cat <<EOF
export ARM64_CC="$ARM64_CC"
export ARM64_STRIP="$ARM64_STRIP"
export ARM64_OBJDUMP="$ARM64_OBJDUMP"
export ARM64_READELF="$ARM64_READELF"
export ARM64_ADDR2LINE="$ARM64_ADDR2LINE"
export ARM64_QEMU="$ARM64_QEMU"
export ARM64_KERNEL_IMAGE="$ARM64_KERNEL_IMAGE"
export ARM64_VMLINUX="$ARM64_VMLINUX"
export ARM64_SYSTEM_MAP="$ARM64_SYSTEM_MAP"
export ARM64_BASE_ROOTFS="$ARM64_BASE_ROOTFS"
EOF
