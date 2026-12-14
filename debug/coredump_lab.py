#!/usr/bin/env python3
"""
coredump_lab.py — Milestone 3B ARM64 Userspace ELF Core Dump Post-Mortem Analyzer.

1) Boots ARM64 QEMU guest, enables core dumps (`ulimit -c unlimited`,
   `core_pattern=/data/cores/core.%e.%p`), triggers `ega-gateway fault-crash --mode null-deref`.
2) Extracts the real ARM64 ELF64 core dump from `/dev/vda4` (GPT sector 100352) via `debugfs`.
3) Parses ELF64 `PT_NOTE` (`NT_PRSTATUS` ARM64 `user_pt_regs`: `pc`, `lr`, `sp`, `x29`, `si_signo`)
   and `PT_LOAD` segments to unwind the userspace stack.
4) Symbolizes faulting PC + LR frames using `aarch64-*-addr2line -e ega-gateway.debug`.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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

# GPT p4 DATA partition offset in 512-byte sectors (from rootfs/build_ab_disk.sh)
DATA_PART_START_SECTOR = 100352
DATA_PART_SECTOR_COUNT = 114688


def parse_elf64_core(core_bytes: bytes) -> Dict[str, Any]:
    if core_bytes[:4] != b"\x7fELF" or core_bytes[4] != 2 or core_bytes[5] != 1:
        raise ValueError("Not a little-endian ELF64 file")
    e_type, e_machine = struct.unpack_from("<HH", core_bytes, 16)
    e_phoff = struct.unpack_from("<Q", core_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", core_bytes, 54)

    loads: List[Tuple[int, int, int, int]] = []  # (vaddr, memsz, offset, filesz)
    notes: List[Tuple[int, bytes]] = []
    prstatus_regs: Optional[Dict[str, int]] = None
    prstatus_sig: Optional[int] = None

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", core_bytes, off
        )
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_memsz, p_offset, p_filesz))
        elif p_type == 4:  # PT_NOTE
            pos = p_offset
            end = p_offset + p_filesz
            while pos + 12 <= end:
                namesz, descsz, ntype = struct.unpack_from("<III", core_bytes, pos)
                pos += 12
                name_pad = (namesz + 3) & ~3
                desc_pad = (descsz + 3) & ~3
                desc_off = pos + name_pad
                desc = core_bytes[desc_off:desc_off + descsz]
                notes.append((ntype, desc))
                if ntype == 1 and descsz >= 384:  # NT_PRSTATUS on ARM64
                    # elf_prstatus: si_signo at 0, cursig at 12, pr_reg (user_pt_regs: 34*8=272B) at 112
                    prstatus_sig = struct.unpack_from("<i", desc, 0)[0]
                    reg_off = 112
                    if reg_off + 34 * 8 <= len(desc):
                        regs = {}
                        for r in range(31):
                            regs[f"x{r}"] = struct.unpack_from("<Q", desc, reg_off + r * 8)[0]
                        regs["sp"] = struct.unpack_from("<Q", desc, reg_off + 31 * 8)[0]
                        regs["pc"] = struct.unpack_from("<Q", desc, reg_off + 32 * 8)[0]
                        regs["pstate"] = struct.unpack_from("<Q", desc, reg_off + 33 * 8)[0]
                        prstatus_regs = regs
                pos = desc_off + desc_pad

    def read_vaddr_u64(vaddr: int) -> Optional[int]:
        for va, memsz, foff, fsz in loads:
            if va <= vaddr < va + min(memsz, fsz) - 7:
                return struct.unpack_from("<Q", core_bytes, foff + (vaddr - va))[0]
        return None

    # Find lowest executable PT_LOAD base (PIE load bias for addr2line offset)
    exec_bases = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, _, p_vaddr, _, _, _, _ = struct.unpack_from("<IIQQQQQQ", core_bytes, off)
        if p_type == 1 and (p_flags & 0x1) != 0:
            exec_bases.append(p_vaddr)
    text_base = min(exec_bases) if exec_bases else 0

    frames: List[int] = []
    if prstatus_regs is not None:
        frames.append(prstatus_regs["pc"])
        frames.append(prstatus_regs["x30"])
        fp = prstatus_regs["x29"]
        seen = set()
        for _ in range(8):
            if fp == 0 or fp in seen or (fp & 7) != 0:
                break
            seen.add(fp)
            next_fp = read_vaddr_u64(fp)
            saved_lr = read_vaddr_u64(fp + 8)
            if next_fp is None or saved_lr is None or saved_lr == 0:
                break
            frames.append(saved_lr)
            fp = next_fp

    return {
        "e_type": e_type,
        "e_machine": e_machine,
        "signal": prstatus_sig,
        "text_base": text_base,
        "regs": prstatus_regs,
        "raw_frames": frames,
    }


def symbolize_addr(addr2line: str, debug_elf: Path, addr: int, text_base: int) -> str:
    rel = addr - text_base if addr >= text_base else addr
    for candidate in (rel, addr):
        out = subprocess.check_output(
            [addr2line, "-f", "-C", "-e", str(debug_elf), f"0x{candidate:x}"],
            text=True,
        ).splitlines()
        if len(out) >= 2 and out[0] != "??":
            return f"{out[0]} ({out[1]})"
    return f"0x{addr:x}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--debug-elf", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    env = detect_env(REPO_ROOT)
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    disk = work / "coredump_disk.img"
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
        _, out = sess.command(
            "TRIGGER_COREDUMP",
            "mkdir -p /data/cores && "
            "echo '/data/cores/core.%e.%p' > /proc/sys/kernel/core_pattern && "
            "sh -c 'ulimit -c unlimited; /usr/bin/ega-gateway fault-crash --mode null-deref'; "
            "rc=$?; echo FAULT_EXIT=$rc; sync; ls -la /data/cores",
            timeout=30.0,
        )
        import re as _re
        m_rc = _re.search(r"FAULT_EXIT=(\d+)", out)
        rc = int(m_rc.group(1)) if m_rc else -1
        shutdown_qemu(proc, sess, timeout=20.0)
    finally:
        if proc.poll() is None:
            shutdown_qemu(proc, sess, timeout=5.0)
        sess.close()

    # Extract /dev/vda4 slice from disk.img and pull core file via debugfs
    data_img = work / "vda4_data.ext4"
    subprocess.run(
        ["dd", f"if={disk}", f"of={data_img}", "bs=512",
         f"skip={DATA_PART_START_SECTOR}", f"count={DATA_PART_SECTOR_COUNT}", "status=none"],
        check=True,
    )
    ls_out = subprocess.check_output(["/usr/sbin/debugfs", "-R", "ls -l /cores", str(data_img)], text=True)
    core_name = None
    for ln in ls_out.splitlines():
        parts = ln.split()
        if parts and parts[-1].startswith("core.ega-gateway"):
            core_name = parts[-1]
            break
    if not core_name:
        raise RuntimeError(f"No core dump found in /data/cores: {ls_out}")

    core_local = work / core_name
    subprocess.run(
        ["/usr/sbin/debugfs", "-R", f"dump /cores/{core_name} {core_local}", str(data_img)],
        check=True,
        capture_output=True,
    )

    parsed = parse_elf64_core(core_local.read_bytes())
    addr2line = env["ARM64_ADDR2LINE"]
    debug_elf = Path(args.debug_elf)
    sym_frames = []
    for addr in parsed["raw_frames"]:
        sym_frames.append({
            "addr": f"0x{addr:016x}",
            "symbol": symbolize_addr(addr2line, debug_elf, addr, parsed["text_base"]),
        })

    sym_text = "\n".join(f["symbol"] for f in sym_frames)
    ok = (
        rc == 139
        and parsed["e_machine"] == 183  # EM_AARCH64
        and parsed["signal"] == 11      # SIGSEGV
        and "ega_trigger_null_deref" in sym_text
        and "ega_fault_dispatch" in sym_text
    )
    report = {
        "schema": "arm64_lab.coredump_analysis/1",
        "verdict": "pass" if ok else "fail",
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "guest_exit_code": rc,
        "core_file": core_name,
        "core_size_bytes": core_local.stat().st_size,
        "elf_machine": parsed["e_machine"],
        "signal": parsed["signal"],
        "fault_pc": f"0x{parsed['regs']['pc']:016x}" if parsed["regs"] else None,
        "symbolized_backtrace": sym_frames,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
    print(f"coredump_lab: verdict={report['verdict']} sig={report['signal']} frames={len(sym_frames)} elapsed={report['elapsed_seconds']}s")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
