#!/usr/bin/env python3
"""
collect_evidence.py — Aggregate all stage JSONs into evidence/latest/summary.json,
SHA256SUMS, and deterministic docs/EVIDENCE_REPORT.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Optional


def load_json(path: str) -> Optional[Dict[str, Any]]:
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Collect and render ARM64 lab evidence")
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--report-md", required=True)
    ap.add_argument("--mode", choices=("full", "host-only"), default="full")
    args = ap.parse_args(argv)

    env = load_json(os.path.join(args.run_dir, "env.json")) or {}
    build_test = load_json(os.path.join(args.run_dir, "build_test.json")) or {}
    cross_build = load_json(os.path.join(args.run_dir, "cross_build.json")) or {}
    hardening = load_json(os.path.join(args.run_dir, "hardening.json")) or {}
    m1_boot = load_json(os.path.join(args.run_dir, "m1_boot.json")) or {}
    ab_ota = load_json(os.path.join(args.run_dir, "ab_ota_qemu.json")) or {}
    gdb_dbg = load_json(os.path.join(args.run_dir, "gdb_kernel_debug.json")) or {}
    coredump = load_json(os.path.join(args.run_dir, "coredump_analysis.json")) or {}
    obs = load_json(os.path.join(args.run_dir, "observability.json")) or {}

    base_aud = hardening.get("baseline_audit", {})
    hard_aud = hardening.get("hardened_audit", {})
    rot = hardening.get("live_log_rotation", {})

    metrics = {
        "mode": args.mode,
        "c_unit_passed": build_test.get("ctest_passed", 0),
        "c_unit_total": build_test.get("ctest_total", 0),
        "cross_binaries_count": len(cross_build.get("artifacts", {})),
        "cross_bootselect_static": bool(cross_build.get("bootselect_static", False)),
        "ext4_rules_total": hard_aud.get("total_rules", 0),
        "ext4_baseline_findings": base_aud.get("findings_count", -1),
        "ext4_hardened_findings": hard_aud.get("findings_count", -1),
        "live_log_rotation_pass": bool(rot.get("pass", False)),
        "m1_boot_passed": m1_boot.get("passed", 0),
        "m1_boot_total": m1_boot.get("total", 0),
        "ab_ota_passed": ab_ota.get("passed", 0),
        "ab_ota_total": ab_ota.get("total", 0),
        "gdb_experiments_passed": gdb_dbg.get("passed", 0),
        "gdb_experiments_total": gdb_dbg.get("total", 0),
        "coredump_signal": coredump.get("signal", 0),
        "coredump_frames": len(coredump.get("symbolized_backtrace", [])),
        "mini_strace_total_syscalls": obs.get("mini_strace", {}).get("total_syscalls", 0),
        "mini_strace_unique_syscalls": obs.get("mini_strace", {}).get("unique_syscalls", 0),
    }

    if args.mode == "full":
        overall = all(
            st.get("verdict") == "pass"
            for st in (build_test, cross_build, hardening, m1_boot, ab_ota, gdb_dbg, coredump, obs)
        )
    else:
        overall = all(
            st.get("verdict") == "pass"
            for st in (build_test, cross_build, hardening)
        )

    summary = {
        "schema": "arm64_lab.assurance/1",
        "verdict": "pass" if overall else "fail",
        "mode": args.mode,
        "environment": env,
        "metrics": metrics,
        "stages": {
            "build_test": build_test,
            "cross_build": cross_build,
            "hardening": hardening,
            "m1_boot": m1_boot,
            "ab_ota_qemu": ab_ota,
            "gdb_kernel_debug": gdb_dbg,
            "coredump_analysis": coredump,
            "observability": obs,
        },
    }

    os.makedirs(args.out_dir, exist_ok=True)
    summary_path = os.path.join(args.out_dir, "summary.json")
    with open(summary_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(summary, fh, indent=2)

    written_files = ["summary.json"]
    for name in (
        "cross_build.json",
        "hardening.json",
        "m1_boot.json",
        "ab_ota_qemu.json",
        "gdb_kernel_debug.json",
        "coredump_analysis.json",
        "observability.json",
    ):
        src = os.path.join(args.run_dir, name)
        if os.path.isfile(src):
            dst = os.path.join(args.out_dir, name)
            with open(src, "r", encoding="utf-8") as sfh:
                data = sfh.read()
            with open(dst, "w", encoding="utf-8", newline="\n") as dfh:
                dfh.write(data)
            written_files.append(name)

    sha_path = os.path.join(args.out_dir, "SHA256SUMS")
    with open(sha_path, "w", encoding="utf-8", newline="\n") as sfh:
        for fn in sorted(written_files):
            fp = os.path.join(args.out_dir, fn)
            sfh.write(f"{sha256_file(fp)}  {fn}\n")

    lines = [
        "# ARM64 Edge OS Lab — Evidence Report",
        "",
        f"- **Overall Verdict**: `{summary['verdict'].upper()}` (`mode={args.mode}`)",
        f"- **Host**: `{env.get('uname', 'unknown')}`",
        f"- **ARM64 Cross-Compiler**: `{cross_build.get('compiler', 'unknown')}`",
        f"- **Git Commit**: `{env.get('git_commit', 'unknown')}`",
        "",
        "## Key Verified Metrics",
        "",
        "| Domain | Metric | Value |",
        "|---|---|---|",
        f"| **Host C11 Build & CTest** | Unit Tests Passed | `{metrics['c_unit_passed']}/{metrics['c_unit_total']}` |",
        f"| **ARM64 Cross-Build** | AArch64 ELF Binaries | `{metrics['cross_binaries_count']}` (bootselect static: `{metrics['cross_bootselect_static']}`) |",
        f"| **Ext4 Static Audit** | Baseline -> Hardened Findings | `{metrics['ext4_baseline_findings']}/{metrics['ext4_rules_total']} -> {metrics['ext4_hardened_findings']}/{metrics['ext4_rules_total']}` |",
        f"| **M1 Real QEMU Boot** | Boot & Service Checks | `{metrics['m1_boot_passed']}/{metrics['m1_boot_total']}` |",
        f"| **M2 Real A/B OTA E2E** | QEMU Dual-Slot & Rollback Scenarios | `{metrics['ab_ota_passed']}/{metrics['ab_ota_total']}` |",
        f"| **M3A Kernel GDB Stub** | Breakpoint & Panic Experiments | `{metrics['gdb_experiments_passed']}/{metrics['gdb_experiments_total']}` |",
        f"| **M3B Core Dump Analysis** | Signal / Symbolized Frames | `SIG{metrics['coredump_signal']}` / `{metrics['coredump_frames']}` frames |",
        f"| **M3C Observability** | `mini-strace` Syscalls Captured | `{metrics['mini_strace_total_syscalls']}` total (`{metrics['mini_strace_unique_syscalls']}` unique) |",
        "",
        "## Evidence Integrity",
        "",
        "- `evidence/latest/summary.json` + per-stage JSONs hashed in `evidence/latest/SHA256SUMS`.",
        "- Verify via: `cd evidence/latest && sha256sum -c SHA256SUMS`.",
        "",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(args.report_md)), exist_ok=True)
    with open(args.report_md, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))

    print(f"collect_evidence: verdict={summary['verdict']} files={len(written_files)}")
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
