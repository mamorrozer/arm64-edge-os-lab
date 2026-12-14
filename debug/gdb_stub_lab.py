#!/usr/bin/env python3
"""
gdb_stub_lab.py — Milestone 3A Automated Kernel GDB Stub Debugging & Panic Analysis.

Experiments:
  1) live_kernel_breakpoint_unwind:
     - Boots ARM64 Linux 6.12.27 with `-gdb tcp:127.0.0.1:<port>`
     - Attaches RSP client, reads `linux_banner` from guest kernel VA (`System.map`)
     - Sets software breakpoint at `ksys_sync`, triggers `sync` inside guest
     - Catches T05 breakpoint hit, dumps ARM64 registers, unwinds frame-pointer call stack
     - Removes breakpoint, resumes, and cleanly powers off guest
  2) kernel_panic_intercept_and_decode:
     - Boots ARM64 Linux 6.12.27 with `init=/bin/true` and `-gdb tcp:... -S`
     - Sets breakpoint at `panic`, continues until `T05` hit inside `panic()`
     - Reads `x0` panic format string from guest memory (`"Attempted to kill init!"`)
     - Unwinds live panic call stack via `x29` frame pointers
     - Removes breakpoint, resumes to capture serial `Kernel panic - not syncing` + `Call trace:`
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
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(REPO_ROOT / "qemu") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "qemu"))

from gdb_rsp_client import GdbRspClient, KernelSymbolTable  # noqa: E402
from qemu_harness import (  # noqa: E402
    QemuGuestSession,
    detect_env,
    find_free_tcp_port,
    launch_qemu,
    shutdown_qemu,
)


def run_exp1_live_breakpoint(env: Dict[str, str], disk_img: Path, symtab: KernelSymbolTable, work: Path) -> Dict[str, Any]:
    sdir = work / "exp1"
    sdir.mkdir(parents=True, exist_ok=True)
    disk = sdir / "disk.img"
    shutil.copy2(disk_img, disk)

    gdb_port = find_free_tcp_port()
    proc = launch_qemu(
        qemu_bin=env["ARM64_QEMU"],
        kernel_img=env["ARM64_KERNEL_IMAGE"],
        disk_img=disk,
        serial_sock=sdir / "serial.sock",
        qemu_log=sdir / "qemu.log",
        gdb_port=gdb_port,
    )
    sess = QemuGuestSession(proc, sdir / "serial.sock", sdir / "serial.raw")
    rsp = GdbRspClient("127.0.0.1", gdb_port)
    try:
        sess.connect(20.0)
        sess.login(timeout=90.0)

        rsp.connect(15.0)
        banner_va = symtab.lookup("linux_banner")
        ksys_sync_va = symtab.lookup("ksys_sync")
        assert banner_va is not None and ksys_sync_va is not None

        linux_banner = rsp.read_cstring(banner_va, 160).strip()
        rsp.set_sw_breakpoint(ksys_sync_va)
        rsp.continue_nowait()

        # Trigger ksys_sync from inside live ARM64 guest
        sess.send(b"sync\n")
        stop_reply = rsp.continue_wait(timeout=15.0) if False else rsp._recv_packet(timeout=15.0)
        regs = rsp.read_registers()
        frames = rsp.unwind_arm64_fp(regs, symtab, max_frames=10)
        pc_sym = symtab.resolve(regs["pc"])

        rsp.remove_sw_breakpoint(ksys_sync_va)
        rsp.continue_nowait()
        sess.wait_for(b"# ", timeout=15.0)
        rc_term = shutdown_qemu(proc, sess, timeout=20.0)

        ok = (
            "Linux version 6.12" in linux_banner
            and stop_reply.startswith("T05")
            and "ksys_sync" in pc_sym
            and len(frames) >= 3
            and rc_term == "guest_poweroff"
        )
        return {
            "id": "exp1_live_kernel_breakpoint_unwind",
            "pass": ok,
            "linux_banner": linux_banner,
            "stop_reply": stop_reply[:64],
            "hit_pc": f"0x{regs['pc']:016x}",
            "hit_symbol": pc_sym,
            "registers": {
                "pc": f"0x{regs['pc']:016x}",
                "sp": f"0x{regs['sp']:016x}",
                "x29": f"0x{regs['x29']:016x}",
                "x30": f"0x{regs['x30']:016x}",
                "cpsr": f"0x{regs['cpsr']:08x}",
            },
            "backtrace": frames,
        }
    finally:
        rsp.close()
        if proc.poll() is None:
            shutdown_qemu(proc, sess, timeout=5.0)
        sess.close()


def run_exp2_panic_intercept(env: Dict[str, str], disk_img: Path, symtab: KernelSymbolTable, work: Path) -> Dict[str, Any]:
    sdir = work / "exp2"
    sdir.mkdir(parents=True, exist_ok=True)
    disk = sdir / "disk.img"
    shutil.copy2(disk_img, disk)

    gdb_port = find_free_tcp_port()
    proc = launch_qemu(
        qemu_bin=env["ARM64_QEMU"],
        kernel_img=env["ARM64_KERNEL_IMAGE"],
        disk_img=disk,
        serial_sock=sdir / "serial.sock",
        qemu_log=sdir / "qemu.log",
        gdb_port=gdb_port,
        paused=False,
        append="rootwait root=/dev/vda2 rw console=ttyAMA0,115200 init=/bin/sh",
    )
    sess = QemuGuestSession(proc, sdir / "serial.sock", sdir / "serial.raw")
    rsp = GdbRspClient("127.0.0.1", gdb_port)
    try:
        sess.connect(20.0)
        sess.wait_for(b"# ", timeout=30.0)
        rsp.connect(15.0)
        panic_va = symtab.lookup("panic")
        assert panic_va is not None

        rsp.set_sw_breakpoint(panic_va)
        rsp.continue_nowait()
        sess.send(b"exit 0\n")
        stop_reply = rsp._recv_packet(timeout=20.0)
        regs = rsp.read_registers()
        panic_msg = rsp.read_cstring(regs["x0"], 120).strip()
        frames = rsp.unwind_arm64_fp(regs, symtab, max_frames=10)
        pc_sym = symtab.resolve(regs["pc"])

        rsp.remove_sw_breakpoint(panic_va)
        rsp.continue_nowait()

        # Capture serial kernel panic & Call trace output
        panic_serial = sess.wait_for(b"end Kernel panic - not syncing", timeout=20.0).decode("utf-8", errors="replace")
        shutdown_qemu(proc, None, timeout=5.0)

        serial_trace = []
        in_trace = False
        for ln in panic_serial.splitlines():
            if "Call trace:" in ln:
                in_trace = True
                continue
            if in_trace:
                if "Code:" in ln or "---[ end Kernel panic" in ln:
                    break
                s = ln.strip()
                if s:
                    serial_trace.append(s)

        ok = (
            stop_reply.startswith("T05")
            and "panic" in pc_sym
            and "Attempted to kill init" in panic_msg
            and len(frames) >= 3
            and "Kernel panic - not syncing" in panic_serial
        )
        return {
            "id": "exp2_kernel_panic_intercept_and_decode",
            "pass": ok,
            "hit_pc": f"0x{regs['pc']:016x}",
            "hit_symbol": pc_sym,
            "panic_message_x0": panic_msg,
            "rsp_backtrace": frames,
            "serial_call_trace": serial_trace[:10],
        }
    finally:
        rsp.close()
        if proc.poll() is None:
            shutdown_qemu(proc, None, timeout=5.0)
        sess.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    env = detect_env(REPO_ROOT)
    sys_map = env.get("ARM64_SYSTEM_MAP", "")
    if not sys_map or not os.path.isfile(sys_map):
        raise FileNotFoundError(f"System.map not found: {sys_map}")

    symtab = KernelSymbolTable(sys_map)
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    exps = [
        run_exp1_live_breakpoint(env, Path(args.disk), symtab, work),
        run_exp2_panic_intercept(env, Path(args.disk), symtab, work),
    ]
    passed = sum(1 for e in exps if e["pass"])
    verdict = "pass" if passed == len(exps) else "fail"
    report = {
        "schema": "arm64_lab.gdb_kernel_debug/1",
        "verdict": verdict,
        "backend": "python_gdb_rsp",
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "passed": passed,
        "total": len(exps),
        "experiments": exps,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
    print(f"gdb_stub_lab: verdict={verdict} passed={passed}/{len(exps)} elapsed={report['elapsed_seconds']}s")
    return 0 if verdict == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
