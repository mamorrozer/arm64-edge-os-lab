#!/usr/bin/env python3
"""
ab_ota_qemu_e2e.py — Milestone 2 Real ARM64 QEMU Dual-Slot A/B OTA & True-Reboot Rollback E2E.

Runs 5 deterministic scenarios on isolated copies of the 96 MiB 4-partition GPT disk:
  S1_happy_upgrade_a_to_b
  S2_corrupt_and_forged_image_reject
  S3_bad_image_true_reboot_auto_rollback
  S4_power_cut_sigkill_recovery
  S5_security_gate_reject_unhardened
"""
from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import shutil
import socketserver
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(REPO_ROOT / "ota") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "ota"))

from pack_ota_bundle import pack_bundle  # noqa: E402
from qemu_harness import (  # noqa: E402
    QemuGuestSession,
    detect_env,
    find_free_tcp_port,
    launch_qemu,
    shutdown_qemu,
)

OTA_KEY = b"ARM64_EDGE_LAB_HMAC_KEY_2026"


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass


class BundleHTTPServer:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.port = find_free_tcp_port()
        handler = functools.partial(QuietHandler, directory=str(directory))
        socketserver.TCPServer.allow_reuse_address = True
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "BundleHTTPServer":
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def poll_host_health(port: int, expected_slot: str, expected_version: str, timeout: float = 15.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    last = data
                    if (
                        data.get("healthy") is True
                        and data.get("slot") == expected_slot
                        and data.get("version") == expected_version
                    ):
                        return data
        except Exception:
            pass
        time.sleep(0.5)
    raise AssertionError(f"Health probe mismatch (want slot={expected_slot}, ver={expected_version}): got {last}")


def wait_eth0_up(session: QemuGuestSession) -> None:
    session.command(
        "WAIT_ETH0",
        "i=0; while [ $i -lt 25 ]; do ifconfig eth0 | grep -q 'inet addr:' && break; sleep 0.4; i=$((i+1)); done; "
        "ifconfig eth0 | grep -q 'inet addr:'",
        timeout=25.0,
    )


def run_s1_happy_upgrade(env: Dict[str, str], base_disk: Path, bundle_dir: Path, work: Path, srv_port: int) -> Dict[str, Any]:
    sdir = work / "s1"
    sdir.mkdir(parents=True, exist_ok=True)
    disk = sdir / "disk.img"
    shutil.copy2(base_disk, disk)
    fwd_port = find_free_tcp_port()
    proc = launch_qemu(env["ARM64_QEMU"], env["ARM64_KERNEL_IMAGE"], disk, sdir / "serial.sock", sdir / "qemu.log", hostfwd_port=fwd_port)
    sess = QemuGuestSession(proc, sdir / "serial.sock", sdir / "serial.raw")
    try:
        sess.connect(20.0)
        sess.login(timeout=90.0)
        wait_eth0_up(sess)

        _, stage_out = sess.command(
            "STAGE_V2",
            f"wget -q -O /data/ota/v2.ext4 http://10.0.2.2:{srv_port}/v2_good.ext4 && "
            f"wget -q -O /data/ota/v2.manifest http://10.0.2.2:{srv_port}/v2_good.manifest && "
            "/usr/bin/ota-ctl stage --image /data/ota/v2.ext4 --manifest /data/ota/v2.manifest --key-file /etc/ota/ota.key",
            timeout=60.0,
        )
        assert '"accepted":true' in stage_out, f"stage failed: {stage_out}"

        sess.send(b"sync; reboot -f\n")
        sess.wait_for(b"[BOOTSELECT] trying pending slot B", timeout=90.0)
        sess.wait_for(b"[OTA] COMMITTED slot=B version=v2.0.0", timeout=60.0)
        sess.login(timeout=60.0, after_console_ready=True)

        _, st_out = sess.command("STATUS_AFTER_UPGRADE", "/usr/bin/ota-ctl status", timeout=20.0)
        status_json = json.loads([ln for ln in st_out.splitlines() if ln.strip().startswith("{")][-1])
        health = poll_host_health(fwd_port, "B", "v2.0.0", timeout=15.0)
        rc_term = shutdown_qemu(proc, sess, timeout=20.0)

        ok = (
            status_json["active_slot"] == "B"
            and status_json["pending_slot"] == "none"
            and status_json["committed_version"] == "v2.0.0"
            and status_json["current_slot"] == "B"
            and status_json["current_version"] == "v2.0.0"
            and health.get("boot_count", 0) >= 2
            and rc_term == "guest_poweroff"
        )
        return {"id": "S1_happy_upgrade_a_to_b", "pass": ok, "status": status_json, "health": health}
    finally:
        if proc.poll() is None:
            shutdown_qemu(proc, sess, timeout=5.0)
        sess.close()


def run_s2_corrupt_and_forged(env: Dict[str, str], base_disk: Path, work: Path, srv_port: int) -> Dict[str, Any]:
    sdir = work / "s2"
    sdir.mkdir(parents=True, exist_ok=True)
    disk = sdir / "disk.img"
    shutil.copy2(base_disk, disk)
    proc = launch_qemu(env["ARM64_QEMU"], env["ARM64_KERNEL_IMAGE"], disk, sdir / "serial.sock", sdir / "qemu.log")
    sess = QemuGuestSession(proc, sdir / "serial.sock", sdir / "serial.raw")
    try:
        sess.connect(20.0)
        sess.login(timeout=90.0)
        wait_eth0_up(sess)

        rc1, out1 = sess.command(
            "CORRUPT_TEST",
            f"wget -q -O /data/ota/good.ext4 http://10.0.2.2:{srv_port}/v2_good.ext4 && "
            f"wget -q -O /data/ota/good.manifest http://10.0.2.2:{srv_port}/v2_good.manifest && "
            "cp /data/ota/good.ext4 /data/ota/corrupt.ext4 && "
            "printf '\\377' | dd of=/data/ota/corrupt.ext4 bs=1 seek=4096 count=1 conv=notrunc 2>/dev/null && "
            "/usr/bin/ota-ctl stage --image /data/ota/corrupt.ext4 --manifest /data/ota/good.manifest --key-file /etc/ota/ota.key",
            timeout=60.0,
            check=False,
        )
        rc2, out2 = sess.command(
            "FORGED_HMAC_TEST",
            "sed 's/^hmac_sha256=.*/hmac_sha256=0000000000000000000000000000000000000000000000000000000000000000/' "
            "/data/ota/good.manifest > /data/ota/forged.manifest && "
            "/usr/bin/ota-ctl stage --image /data/ota/good.ext4 --manifest /data/ota/forged.manifest --key-file /etc/ota/ota.key",
            timeout=30.0,
            check=False,
        )
        _, st_out = sess.command("STATUS_UNCHANGED", "/usr/bin/ota-ctl status", timeout=15.0)
        status_json = json.loads([ln for ln in st_out.splitlines() if ln.strip().startswith("{")][-1])
        shutdown_qemu(proc, sess, timeout=20.0)

        ok = (
            rc1 != 0
            and "sha256_mismatch" in out1
            and rc2 != 0
            and "signature_invalid" in out2
            and status_json["active_slot"] == "A"
            and status_json["pending_slot"] == "none"
        )
        return {
            "id": "S2_corrupt_and_forged_image_reject",
            "pass": ok,
            "corrupt_rc": rc1,
            "forged_rc": rc2,
            "status": status_json,
        }
    finally:
        if proc.poll() is None:
            shutdown_qemu(proc, sess, timeout=5.0)
        sess.close()


def run_s3_true_reboot_rollback(env: Dict[str, str], base_disk: Path, work: Path, srv_port: int) -> Dict[str, Any]:
    sdir = work / "s3"
    sdir.mkdir(parents=True, exist_ok=True)
    disk = sdir / "disk.img"
    shutil.copy2(base_disk, disk)
    fwd_port = find_free_tcp_port()
    proc = launch_qemu(env["ARM64_QEMU"], env["ARM64_KERNEL_IMAGE"], disk, sdir / "serial.sock", sdir / "qemu.log", hostfwd_port=fwd_port)
    sess = QemuGuestSession(proc, sdir / "serial.sock", sdir / "serial.raw")
    try:
        sess.connect(20.0)
        sess.login(timeout=90.0)
        wait_eth0_up(sess)

        _, stage_out = sess.command(
            "STAGE_BAD_V2",
            f"wget -q -O /data/ota/bad.ext4 http://10.0.2.2:{srv_port}/v2_bad.ext4 && "
            f"wget -q -O /data/ota/bad.manifest http://10.0.2.2:{srv_port}/v2_bad.manifest && "
            "/usr/bin/ota-ctl stage --image /data/ota/bad.ext4 --manifest /data/ota/bad.manifest --key-file /etc/ota/ota.key",
            timeout=60.0,
        )
        assert '"accepted":true' in stage_out

        # Trigger true reboot; do NOT intervene across the 3 failed Slot B boots
        sess.send(b"sync; reboot -f\n")
        sess.wait_for(b"[BOOTSELECT] trying pending slot B (attempts_left 3 -> 2)", timeout=60.0)
        sess.wait_for(b"[OTA] HEALTH_CHECK_FAILED slot=B triggering_real_reboot", timeout=60.0)
        sess.wait_for(b"[BOOTSELECT] trying pending slot B (attempts_left 2 -> 1)", timeout=60.0)
        sess.wait_for(b"[OTA] HEALTH_CHECK_FAILED slot=B triggering_real_reboot", timeout=60.0)
        sess.wait_for(b"[BOOTSELECT] trying pending slot B (attempts_left 1 -> 0)", timeout=60.0)
        sess.wait_for(b"[OTA] HEALTH_CHECK_FAILED slot=B triggering_real_reboot", timeout=60.0)
        sess.wait_for(b"[BOOTSELECT] AUTO_ROLLBACK to fallback slot A", timeout=60.0)
        sess.login(timeout=60.0)
        _, st_out = sess.command("STATUS_AFTER_ROLLBACK", "/usr/bin/ota-ctl status", timeout=20.0)
        status_json = json.loads([ln for ln in st_out.splitlines() if ln.strip().startswith("{")][-1])
        health = poll_host_health(fwd_port, "A", "v1.0.0", timeout=15.0)
        rc_term = shutdown_qemu(proc, sess, timeout=20.0)

        ok = (
            status_json["active_slot"] == "A"
            and status_json["pending_slot"] == "none"
            and status_json["rollback_count"] == 1
            and status_json["current_slot"] == "A"
            and status_json["current_version"] == "v1.0.0"
            and rc_term == "guest_poweroff"
        )
        return {"id": "S3_bad_image_true_reboot_auto_rollback", "pass": ok, "status": status_json, "health": health}
    finally:
        if proc.poll() is None:
            shutdown_qemu(proc, sess, timeout=5.0)
        sess.close()


def run_s4_power_cut_recovery(env: Dict[str, str], base_disk: Path, work: Path) -> Dict[str, Any]:
    sdir = work / "s4"
    sdir.mkdir(parents=True, exist_ok=True)
    disk = sdir / "disk.img"
    shutil.copy2(base_disk, disk)

    # Boot 1: inject orphan temp files, sync, then SIGKILL QEMU
    proc1 = launch_qemu(env["ARM64_QEMU"], env["ARM64_KERNEL_IMAGE"], disk, sdir / "s4_1.sock", sdir / "s4_1.log")
    sess1 = QemuGuestSession(proc1, sdir / "s4_1.sock", sdir / "s4_1.raw")
    try:
        sess1.connect(20.0)
        sess1.login(timeout=90.0)
        sess1.command(
            "INJECT_ORPHANS",
            "printf 'orphan_env' > /bootstate/boot_env.kv.tmp.99999 && "
            "printf 'orphan_img' > /data/ota/slot_b.staging.tmp && sync",
            timeout=20.0,
        )
        proc1.kill()
        proc1.wait(timeout=5.0)
    finally:
        sess1.close()

    # Boot 2: cold boot same disk, verify orphan cleanup & clean Slot A recovery
    fwd_port = find_free_tcp_port()
    proc2 = launch_qemu(env["ARM64_QEMU"], env["ARM64_KERNEL_IMAGE"], disk, sdir / "s4_2.sock", sdir / "s4_2.log", hostfwd_port=fwd_port)
    sess2 = QemuGuestSession(proc2, sdir / "s4_2.sock", sdir / "s4_2.raw")
    try:
        sess2.connect(20.0)
        boot_txt = sess2.login(timeout=90.0).decode("utf-8", errors="replace")
        _, rec_out = sess2.command(
            "VERIFY_RECOVERY",
            "test ! -e /bootstate/boot_env.kv.tmp.99999 && test ! -e /data/ota/slot_b.staging.tmp && /usr/bin/ota-ctl status",
            timeout=20.0,
        )
        status_json = json.loads([ln for ln in rec_out.splitlines() if ln.strip().startswith("{")][-1])
        health = poll_host_health(fwd_port, "A", "v1.0.0", timeout=15.0)
        rc_term = shutdown_qemu(proc2, sess2, timeout=20.0)

        ok = (
            "[BOOTSELECT] cleaned_orphans=1" in boot_txt
            and status_json["active_slot"] == "A"
            and status_json["boot_count"] >= 2
            and rc_term == "guest_poweroff"
        )
        return {"id": "S4_power_cut_sigkill_recovery", "pass": ok, "status": status_json, "health": health}
    finally:
        if proc2.poll() is None:
            shutdown_qemu(proc2, sess2, timeout=5.0)
        sess2.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--cross-dir", required=True)
    ap.add_argument("--baseline-img", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    env = detect_env(REPO_ROOT)
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    bundle_dir = work / "bundles"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    # Build v2.0.0 (good) and v2.1.0-bad (fail marker) hardened Slot B ext4 bundles
    v2_good_dir = work / "build_v2_good"
    v2_bad_dir = work / "build_v2_bad"
    for cmd in (
        ["bash", str(REPO_ROOT / "rootfs" / "build_arm64_rootfs.sh"),
         "--cross-dir", args.cross_dir, "--out-dir", str(v2_good_dir),
         "--version", "v2.0.0", "--slot-name", "B"],
        ["bash", str(REPO_ROOT / "rootfs" / "build_arm64_rootfs.sh"),
         "--cross-dir", args.cross_dir, "--out-dir", str(v2_bad_dir),
         "--version", "v2.1.0-bad", "--slot-name", "B", "--inject-fail-boot"],
    ):
        import subprocess
        subprocess.run(cmd, check=True)

    p_good = pack_bundle(v2_good_dir / "rootfs_hardened.ext4", "v2.0.0", OTA_KEY, bundle_dir, "v2_good")
    p_bad = pack_bundle(v2_bad_dir / "rootfs_hardened.ext4", "v2.1.0-bad", OTA_KEY, bundle_dir, "v2_bad")
    assert p_good["accepted"] and p_bad["accepted"]

    scenarios: List[Dict[str, Any]] = []
    t0 = time.monotonic()

    with BundleHTTPServer(bundle_dir) as srv:
        scenarios.append(run_s1_happy_upgrade(env, Path(args.disk), bundle_dir, work, srv.port))
        scenarios.append(run_s2_corrupt_and_forged(env, Path(args.disk), work, srv.port))
        scenarios.append(run_s3_true_reboot_rollback(env, Path(args.disk), work, srv.port))

    scenarios.append(run_s4_power_cut_recovery(env, Path(args.disk), work))

    # S5: Security gate rejects unhardened baseline rootfs
    s5_res = pack_bundle(Path(args.baseline_img), "v2.0.0-unhardened", OTA_KEY, work / "s5_out", "unhardened")
    scenarios.append({
        "id": "S5_security_gate_reject_unhardened",
        "pass": (not s5_res["accepted"]) and s5_res["reason"] == "security_gate_rejected",
        "detail": {"reason": s5_res.get("reason"), "findings_count": s5_res.get("findings_count")},
    })

    passed = sum(1 for s in scenarios if s["pass"])
    verdict = "pass" if passed == len(scenarios) else "fail"
    report = {
        "schema": "arm64_lab.ab_ota_qemu/1",
        "verdict": verdict,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "passed": passed,
        "total": len(scenarios),
        "scenarios": scenarios,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
    print(f"ab_ota_qemu: verdict={verdict} passed={passed}/{len(scenarios)} elapsed={report['elapsed_seconds']}s")
    return 0 if verdict == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
