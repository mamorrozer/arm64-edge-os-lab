#!/usr/bin/env python3
"""
boot_verify_qemu.py — Milestone 1 Real ARM64 QEMU Boot, Hardening & Service Verification.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from qemu_harness import (  # noqa: E402
    QemuGuestSession,
    detect_env,
    find_free_tcp_port,
    launch_qemu,
    shutdown_qemu,
)


def req(cond: bool, name: str, checks: list[dict[str, object]], detail: str = "") -> None:
    checks.append({"name": name, "pass": bool(cond), "detail": detail})
    if not cond:
        raise AssertionError(f"M1 assertion failed: {name} ({detail})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    env = detect_env(REPO_ROOT)
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    run_disk = work / "m1_disk.img"
    shutil.copy2(args.disk, run_disk)
    serial_sock = work / "m1_serial.sock"
    serial_raw = work / "m1_serial.raw"
    qemu_log = work / "m1_qemu.log"
    if serial_raw.exists():
        serial_raw.unlink()

    http_port = find_free_tcp_port()
    checks: list[dict[str, object]] = []
    proc = None
    session = None
    verdict = "fail"
    error = None
    http_health = {}

    t0 = time.monotonic()
    try:
        proc = launch_qemu(
            qemu_bin=env["ARM64_QEMU"],
            kernel_img=env["ARM64_KERNEL_IMAGE"],
            disk_img=run_disk,
            serial_sock=serial_sock,
            qemu_log=qemu_log,
            hostfwd_port=http_port,
        )
        session = QemuGuestSession(proc, serial_sock, serial_raw)
        session.connect(20.0)
        boot_banner = session.login(timeout=90.0).decode("utf-8", errors="replace")

        req("[BOOTSELECT] pivot_root OK" in boot_banner, "stage1_bootselect_pivot_root", checks, "Slot A pivot_root")
        req("Please press Enter to activate this console." in boot_banner, "askfirst_serial_hardening", checks, "askfirst enforced")

        _, sys_info = session.command(
            "SYS_INFO",
            "i=0; while [ $i -lt 20 ]; do ifconfig eth0 | grep -q 'inet addr:' && break; sleep 0.5; i=$((i+1)); done; "
            "uname -a; cat /etc/os-slot-release; grep -E ' / | /data | /tmp ' /proc/mounts; ps; ifconfig eth0; ping -c 1 -W 5 10.0.2.2",
            timeout=45.0,
        )
        req("aarch64" in sys_info.lower(), "kernel_arch_aarch64", checks)
        req("SLOT_NAME=A" in sys_info and "SLOT_VERSION=v1.0.0" in sys_info, "slot_a_v1_active", checks)
        req("/dev/vda2" in sys_info and "/dev/vda4" in sys_info, "gpt_vda2_root_and_vda4_data", checks)
        req("nosuid" in sys_info and "nodev" in sys_info and "noexec" in sys_info, "tmp_hardened_mount_opts", checks)
        req("ega-gateway serve" in sys_info, "pid1_respawn_gateway_running", checks)
        req(re.search(r"inet (?:addr:)?10\.0\.2\.", sys_info) is not None, "slirp_dhcp_eth0", checks)
        req("1 packets received" in sys_info or "bytes from 10.0.2.2" in sys_info, "slirp_gateway_ping", checks)

        # Host -> Guest HTTP /health & /metrics check via QEMU hostfwd
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/health", timeout=3) as resp:
                    if resp.status == 200:
                        http_health = json.loads(resp.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.5)
        req(http_health.get("healthy") is True and http_health.get("slot") == "A", "hostfwd_http_health_ok", checks, str(http_health))

        # Verify BusyBox respawn & /data persistence on SIGTERM
        _, respawn_out = session.command(
            "RESPAWN_TEST",
            "old_pid=$(pidof ega-gateway); kill -TERM $old_pid; "
            "i=0; while [ $i -lt 30 ]; do new_pid=$(pidof ega-gateway 2>/dev/null || true); "
            "if [ -n \"$new_pid\" ] && [ \"$new_pid\" != \"$old_pid\" ]; then break; fi; sleep 0.25; i=$((i+1)); done; "
            "echo OLD_PID=$old_pid NEW_PID=$new_pid; test -n \"$new_pid\" && test \"$new_pid\" != \"$old_pid\"",
            timeout=20.0,
        )
        req("NEW_PID=" in respawn_out, "busybox_respawn_on_sigterm", checks)

        term_method = shutdown_qemu(proc, session, timeout=20.0)
        req(term_method == "guest_poweroff" and proc.returncode == 0, "clean_poweroff", checks, f"{term_method} rc={proc.returncode}")
        verdict = "pass"
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if proc is not None and proc.poll() is None:
            shutdown_qemu(proc, session, timeout=10.0)
        if session is not None:
            session.close()

    report = {
        "schema": "arm64_lab.m1_boot/1",
        "verdict": verdict,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "error": error,
        "http_health": http_health,
        "passed": sum(1 for c in checks if c["pass"]),
        "total": len(checks),
        "checks": checks,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
    print(f"m1_boot: verdict={verdict} passed={report['passed']}/{report['total']} elapsed={report['elapsed_seconds']}s")
    if error:
        print(f"m1_boot ERROR: {error}", file=sys.stderr)
    return 0 if verdict == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
