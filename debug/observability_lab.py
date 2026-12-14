#!/usr/bin/env python3
"""
observability_lab.py — Milestone 3C Runtime `mini-strace` & `/proc` Resource Observability Lab.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(REPO_ROOT / "qemu") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "qemu"))

from qemu_harness import (  # noqa: E402
    QemuGuestSession,
    detect_env,
    launch_qemu,
    shutdown_qemu,
)


def parse_proc_status(txt: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key in ("Name", "State", "Pid", "Threads", "VmSize", "VmRSS", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
        m = re.search(rf"^{key}:\s*(.+)$", txt, re.MULTILINE)
        if m:
            out[key] = m.group(1).strip()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    env = detect_env(REPO_ROOT)
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    disk = work / "obs_disk.img"
    shutil.copy2(args.disk, disk)

    t0 = time.monotonic()
    proc = launch_qemu(
        qemu_bin=env["ARM64_QEMU"],
        kernel_img=env["ARM64_KERNEL_IMAGE"],
        disk_img=disk,
        serial_sock=work / "serial.sock",
        qemu_log=work / "qemu.log",
    )
    sess = QemuGuestSession(proc, work / "serial.sock", work / "serial.raw")
    try:
        sess.connect(20.0)
        sess.login(timeout=90.0)

        _, strace_raw = sess.command(
            "MINI_STRACE",
            "mkdir -p /data/observability && "
            "/usr/bin/mini-strace --json /data/observability/strace.json -- "
            "/usr/bin/ega-gateway health-check --state-file /data/gateway/obs.state >/dev/null && "
            "cat /data/observability/strace.json",
            timeout=30.0,
        )
        m = re.search(r"(\{.*\})", strace_raw, re.DOTALL)
        if not m:
            raise RuntimeError(f"Cannot parse mini-strace JSON: {strace_raw}")
        strace_json = json.loads(m.group(1))

        _, proc_raw = sess.command(
            "PROC_TELEMETRY",
            "gpid=$(pidof ega-gateway | awk '{print $1}'); "
            "echo __STATUS__; cat /proc/$gpid/status; "
            "echo __FD_COUNT__; ls -1 /proc/$gpid/fd | wc -l; "
            "echo __MEMINFO__; head -n 5 /proc/meminfo; "
            "echo __LOADAVG__; cat /proc/loadavg; "
            "echo __DF__; df -k / /data /tmp",
            timeout=20.0,
        )
        shutdown_qemu(proc, sess, timeout=20.0)
    finally:
        if proc.poll() is None:
            shutdown_qemu(proc, sess, timeout=5.0)
        sess.close()

    status_blk = proc_raw.split("__STATUS__")[1].split("__FD_COUNT__")[0]
    fd_blk = proc_raw.split("__FD_COUNT__")[1].split("__MEMINFO__")[0].strip()
    mem_blk = proc_raw.split("__MEMINFO__")[1].split("__LOADAVG__")[0].strip()
    load_blk = proc_raw.split("__LOADAVG__")[1].split("__DF__")[0].strip()
    df_blk = proc_raw.split("__DF__")[1].strip()

    proc_status = parse_proc_status(status_blk)
    fd_count = int(fd_blk.splitlines()[0].strip()) if fd_blk else 0

    ok = (
        strace_json.get("child_exit_code") == 0
        and strace_json.get("total_syscalls", 0) >= 20
        and strace_json.get("unique_syscalls", 0) >= 8
        and proc_status.get("Name") == "ega-gateway"
        and fd_count >= 3
    )
    report = {
        "schema": "arm64_lab.observability/1",
        "verdict": "pass" if ok else "fail",
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "mini_strace": strace_json,
        "gateway_proc_status": proc_status,
        "gateway_open_fds": fd_count,
        "meminfo_head": mem_blk.splitlines(),
        "loadavg": load_blk.splitlines()[0] if load_blk else "",
        "df_kb": df_blk.splitlines(),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
    print(
        f"observability_lab: verdict={report['verdict']} "
        f"syscalls={strace_json.get('total_syscalls')} "
        f"unique={strace_json.get('unique_syscalls')} "
        f"vm_rss={proc_status.get('VmRSS')} fds={fd_count}"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
