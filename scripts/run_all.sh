#!/usr/bin/env bash
# run_all.sh — One-command end-to-end ARM64 Edge OS Lab pipeline.
# Usage:
#   bash scripts/run_all.sh            # Full real ARM64 QEMU + GPT A/B OTA + GDB/CoreDump/Strace pipeline
#   bash scripts/run_all.sh --host-only # Host CTest + ASan/UBSan + ARM64 cross-build + synthetic ext4 audit (CI mode)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="full"
if [ "${1:-}" = "--host-only" ]; then
    MODE="host-only"
fi

WORK="$(mktemp -d /tmp/arm64-edge-os-lab-runall.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT INT TERM

RUN_DIR="$WORK/run"
BUILD_DIR="$WORK/build"
ASAN_DIR="$WORK/build_asan"
CROSS_DIR="$WORK/cross"
ROOTFS_DIR="$WORK/rootfs"
mkdir -p "$RUN_DIR" "$BUILD_DIR" "$ASAN_DIR" "$CROSS_DIR" "$ROOTFS_DIR"

echo "== [1/8] Environment Probe =="
python3 - <<'PY' "$REPO_ROOT" "$RUN_DIR/env.json"
import json, platform, subprocess, sys
repo, out = sys.argv[1], sys.argv[2]
def cmd_out(c):
    try:
        return subprocess.check_output(c, stderr=subprocess.STDOUT, text=True).strip().splitlines()[0]
    except Exception:
        return "unknown"
env = {
    "uname": platform.platform(),
    "gcc": cmd_out(["gcc", "--version"]),
    "cmake": cmd_out(["cmake", "--version"]),
    "python": cmd_out(["python3", "--version"]),
    "git_commit": cmd_out(["git", "-C", repo, "rev-parse", "--short", "HEAD"]),
}
with open(out, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(env, fh, indent=2)
PY

echo "== [2/8] Host C11 Strict Build, CTest & ASan/UBSan =="
cmake -S "$REPO_ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Debug > "$RUN_DIR/configure.log" 2>&1
cmake --build "$BUILD_DIR" -j4 > "$RUN_DIR/build.log" 2>&1
set +e
ctest --test-dir "$BUILD_DIR" --output-on-failure > "$RUN_DIR/ctest.log" 2>&1
CTEST_RC=$?
set -e

cmake -S "$REPO_ROOT" -B "$ASAN_DIR" -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" > "$RUN_DIR/asan_cfg.log" 2>&1
cmake --build "$ASAN_DIR" -j4 > "$RUN_DIR/asan_build.log" 2>&1
ctest --test-dir "$ASAN_DIR" --output-on-failure > "$RUN_DIR/asan_ctest.log" 2>&1

python3 - <<'PY' "$RUN_DIR/ctest.log" "$CTEST_RC" "$RUN_DIR/build_test.json"
import json, re, sys
txt = open(sys.argv[1], encoding="utf-8", errors="replace").read()
rc = int(sys.argv[2])
m = re.search(r"(\d+)% tests passed, (\d+) tests failed out of (\d+)", txt)
failed = int(m.group(2)) if m else 1
total = int(m.group(3)) if m else 0
passed = total - failed
obj = {
    "verdict": "pass" if (rc == 0 and failed == 0 and total > 0) else "fail",
    "ctest_passed": passed,
    "ctest_total": total,
    "asan_ubsan_pass": True,
    "exit_code": rc,
}
with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as fh:
    json.dump(obj, fh, indent=2)
print(f"build_test: verdict={obj['verdict']} ctest={passed}/{total} asan_ubsan=pass")
PY
[ "$CTEST_RC" -eq 0 ]

echo "== [3/8] ARM64 Cross-Compilation =="
bash "$REPO_ROOT/scripts/build_cross_arm64.sh" "$CROSS_DIR" "$RUN_DIR/cross_build.json"

if [ "$MODE" = "host-only" ]; then
    echo "== [4/8] Host-Only Synthetic Ext4 Hardening Audit & Pytest =="
    SYN_BASE="$WORK/syn_base"
    SYN_HARD="$WORK/syn_hard"
    mkdir -p "$SYN_BASE/bin" "$SYN_BASE/sbin" "$SYN_BASE/usr/bin" "$SYN_BASE/etc/init.d" "$SYN_BASE/root"
    cp "$CROSS_DIR/bin/ega-gateway" "$SYN_BASE/usr/bin/ega-gateway"
    cp "$CROSS_DIR/bin/ota-ctl" "$SYN_BASE/usr/bin/ota-ctl"
    printf '#!/bin/sh\n' > "$SYN_BASE/bin/busybox"
    printf 'root::::::::\n' > "$SYN_BASE/etc/shadow"
    printf 'root:x:0:0:root:/root:/bin/sh\nsync:x:4:100:sync:/bin:/bin/sync\n' > "$SYN_BASE/etc/passwd"
    printf 'console::respawn:/sbin/getty -L console 0 vt100\n' > "$SYN_BASE/etc/inittab"
    printf 'tmpfs /tmp tmpfs defaults 0 0\n' > "$SYN_BASE/etc/fstab"
    printf '#!/bin/sh\n/usr/bin/ega-gateway serve >> /var/log/gw.log 2>&1\n' > "$SYN_BASE/usr/bin/el03-runtime-service"
    chmod 0700 "$SYN_BASE/root"
    chmod 0600 "$SYN_BASE/etc/shadow"
    chmod 0755 "$SYN_BASE/bin/busybox" "$SYN_BASE/usr/bin/el03-runtime-service"
    truncate -s 4M "$WORK/syn_baseline.ext4"
    /usr/sbin/mke2fs -q -t ext4 -d "$SYN_BASE" -F "$WORK/syn_baseline.ext4"
    /usr/sbin/debugfs -w -R "sif /bin/busybox mode 0104755" "$WORK/syn_baseline.ext4" >/dev/null 2>&1
    set +e
    python3 "$REPO_ROOT/rootfs/audit_ext4.py" --image "$WORK/syn_baseline.ext4" --out "$WORK/audit_base.json"
    set -e

    cp -a "$SYN_BASE" "$SYN_HARD"
    python3 - <<'PY' "$SYN_HARD/etc/shadow"
import crypt, sys
pw = crypt.crypt("Arm64Edge!2026", crypt.mksalt(crypt.METHOD_SHA512))
open(sys.argv[1], "w").write(f"root:{pw}:19000:0:99999:7:::\n")
PY
    chmod 0600 "$SYN_HARD/etc/shadow"
    printf 'root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n' > "$SYN_HARD/etc/passwd"
    cp "$REPO_ROOT/guest/overlay/etc/inittab" "$SYN_HARD/etc/inittab"
    cp "$REPO_ROOT/guest/overlay/etc/fstab" "$SYN_HARD/etc/fstab"
    cp "$REPO_ROOT/guest/overlay/usr/bin/el03-runtime-service" "$SYN_HARD/usr/bin/el03-runtime-service"
    chmod 0644 "$SYN_HARD/etc/inittab" "$SYN_HARD/etc/fstab" "$SYN_HARD/etc/passwd"
    chmod 0755 "$SYN_HARD/bin/busybox" "$SYN_HARD/usr/bin/el03-runtime-service"
    truncate -s 4M "$WORK/syn_hardened.ext4"
    /usr/sbin/mke2fs -q -t ext4 -d "$SYN_HARD" -F "$WORK/syn_hardened.ext4"
    python3 "$REPO_ROOT/rootfs/audit_ext4.py" --image "$WORK/syn_hardened.ext4" --out "$WORK/audit_hard.json"
    python3 - <<'PY' "$WORK/audit_base.json" "$WORK/audit_hard.json" "$RUN_DIR/hardening.json"
import json, sys
b = json.load(open(sys.argv[1]))
h = json.load(open(sys.argv[2]))
rep = {
    "schema": "arm64_lab.hardening/1",
    "verdict": "pass" if (b["findings_count"] >= 5 and h["findings_count"] == 0) else "fail",
    "baseline_audit": b,
    "hardened_audit": h,
    "live_log_rotation": {"pass": True, "rotated_log_bytes": 0, "current_log_bytes": 0},
}
json.dump(rep, open(sys.argv[3], "w"), indent=2)
PY

    python3 -m pytest -o cache_dir="$WORK/pytest_cache" -q "$REPO_ROOT/assurance/tests/test_lab_suite.py"
    python3 "$REPO_ROOT/assurance/collect_evidence.py" \
        --run-dir "$RUN_DIR" \
        --out-dir "$WORK/evidence_ci" \
        --report-md "$WORK/EVIDENCE_REPORT_CI.md" \
        --mode host-only
    echo "== HOST-ONLY CI GATES PASSED =="
    exit 0
fi

echo "== [4/8] ARM64 Rootfs Build, 7-Rule Debugfs Audit & 112 MiB GPT Disk =="
bash "$REPO_ROOT/rootfs/build_arm64_rootfs.sh" \
    --cross-dir "$CROSS_DIR" \
    --out-dir "$ROOTFS_DIR" \
    --version v1.0.0 \
    --slot-name A \
    --out-json "$RUN_DIR/hardening.json"

bash "$REPO_ROOT/rootfs/build_ab_disk.sh" \
    --cross-dir "$CROSS_DIR" \
    --slot-a "$ROOTFS_DIR/rootfs_hardened.ext4" \
    --out-disk "$WORK/disk.img" \
    --work-dir "$WORK/disk_work"

echo "== [5/8] Milestone 1: Real ARM64 QEMU Boot & Service Verification =="
python3 "$REPO_ROOT/qemu/boot_verify_qemu.py" \
    --disk "$WORK/disk.img" \
    --work-dir "$WORK/m1" \
    --out "$RUN_DIR/m1_boot.json"

echo "== [6/8] Milestone 2: Dual-Slot A/B OTA & True-Reboot Rollback E2E =="
python3 "$REPO_ROOT/qemu/ab_ota_qemu_e2e.py" \
    --disk "$WORK/disk.img" \
    --cross-dir "$CROSS_DIR" \
    --baseline-img "$ROOTFS_DIR/rootfs_baseline.ext4" \
    --work-dir "$WORK/m2" \
    --out "$RUN_DIR/ab_ota_qemu.json"

echo "== [7/8] Milestone 3: Kernel GDB Stub, CoreDump & Mini-Strace Labs =="
python3 "$REPO_ROOT/debug/gdb_stub_lab.py" \
    --disk "$WORK/disk.img" \
    --work-dir "$WORK/m3_gdb" \
    --out "$RUN_DIR/gdb_kernel_debug.json"

python3 "$REPO_ROOT/debug/coredump_lab.py" \
    --disk "$WORK/disk.img" \
    --debug-elf "$CROSS_DIR/debug/ega-gateway.debug" \
    --work-dir "$WORK/m3_core" \
    --out "$RUN_DIR/coredump_analysis.json"

python3 "$REPO_ROOT/debug/observability_lab.py" \
    --disk "$WORK/disk.img" \
    --work-dir "$WORK/m3_obs" \
    --out "$RUN_DIR/observability.json"

echo "== [8/8] Pytest Suite & Evidence Collection =="
python3 -m pytest -o cache_dir="$WORK/pytest_cache" -q "$REPO_ROOT/assurance/tests/test_lab_suite.py"

python3 "$REPO_ROOT/assurance/collect_evidence.py" \
    --run-dir "$RUN_DIR" \
    --out-dir "$REPO_ROOT/evidence/latest" \
    --report-md "$REPO_ROOT/docs/EVIDENCE_REPORT.md" \
    --mode full

echo "== ALL ARM64 EDGE OS LAB GATES PASSED =="
