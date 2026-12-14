#!/usr/bin/env python3
"""
audit_ext4.py — Pure `debugfs` Static Security Auditor for ext4 Rootfs Images.

Reads inode metadata and file contents directly from `.ext4` images using
`/usr/sbin/debugfs`, completely eliminating NTFS `rdump` 0777 permission artifacts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

DEBUGFS_BIN = "/usr/sbin/debugfs"


def run_debugfs(image: str, cmd: str) -> Tuple[int, str, str]:
    proc = subprocess.run(
        [DEBUGFS_BIN, "-R", cmd, image],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return proc.returncode, proc.stdout, proc.stderr


def stat_mode(image: str, path: str) -> Optional[int]:
    rc, out, _ = run_debugfs(image, f"stat {path}")
    if rc != 0:
        return None
    m = re.search(r"Mode:\s*(0[0-7]+)", out)
    if not m:
        return None
    return int(m.group(1), 8) & 0o7777


def cat_file(image: str, path: str) -> Optional[str]:
    rc, out, err = run_debugfs(image, f"cat {path}")
    if rc != 0 or "File not found" in err:
        return None
    return out


def list_world_writable(image: str, dirs: List[str]) -> List[str]:
    bad: List[str] = []
    for d in dirs:
        rc, out, _ = run_debugfs(image, f"ls -l {d}")
        if rc != 0:
            continue
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 8:
                continue
            try:
                mode_oct = int(parts[1], 8)
            except ValueError:
                continue
            name = parts[-1]
            if name in (".", ".."):
                continue
            if (mode_oct & 0o170000) == 0o100000 and (mode_oct & 0o0002) != 0:
                bad.append(f"{d.rstrip('/')}/{name} (mode={oct(mode_oct & 0o7777)})")
    return bad


def audit_image(image: str) -> Dict[str, object]:
    rules: List[Dict[str, object]] = []

    # R01: root password in /etc/shadow
    shadow = cat_file(image, "/etc/shadow")
    shadow_mode = stat_mode(image, "/etc/shadow")
    r01_ok = False
    r01_detail = "missing /etc/shadow"
    if shadow is not None:
        root_line = ""
        for line in shadow.splitlines():
            if line.startswith("root:"):
                root_line = line
                break
        if root_line:
            pw_field = root_line.split(":")[1] if ":" in root_line else ""
            if pw_field.startswith("$6$") or pw_field.startswith("$y$") or pw_field in ("!", "*"):
                r01_ok = shadow_mode == 0o600
                r01_detail = f"root hash present, mode={oct(shadow_mode) if shadow_mode is not None else 'none'}"
            else:
                r01_detail = f"empty/weak root password field ({root_line!r})"
    rules.append({"id": "R01_ROOT_PASSWORD", "pass": r01_ok, "detail": r01_detail})

    # R02: serial getty must not auto-respawn
    inittab = cat_file(image, "/etc/inittab")
    r02_ok = False
    r02_detail = "missing /etc/inittab"
    if inittab is not None:
        getty_lines = [ln.strip() for ln in inittab.splitlines() if "getty" in ln and not ln.strip().startswith("#")]
        respawn_getty = [ln for ln in getty_lines if "::respawn:" in ln]
        if not respawn_getty:
            r02_ok = True
            r02_detail = f"getty hardened ({getty_lines[0] if getty_lines else 'disabled'})"
        else:
            r02_detail = f"unauthenticated respawn getty: {respawn_getty[0]}"
    rules.append({"id": "R02_SERIAL_GETTY", "pass": r02_ok, "detail": r02_detail})

    # R03: /bin/busybox must not have global setuid without /etc/busybox.conf
    bb_mode = stat_mode(image, "/bin/busybox")
    bb_conf = cat_file(image, "/etc/busybox.conf")
    r03_ok = False
    if bb_mode is None:
        r03_detail = "missing /bin/busybox"
    elif (bb_mode & 0o4000) == 0:
        r03_ok = True
        r03_detail = f"/bin/busybox mode={oct(bb_mode)} (no setuid)"
    elif bb_conf is not None and "[SUID]" in bb_conf:
        r03_ok = True
        r03_detail = f"/bin/busybox mode={oct(bb_mode)} with /etc/busybox.conf whitelist"
    else:
        r03_detail = f"/bin/busybox mode={oct(bb_mode)} setuid without /etc/busybox.conf"
    rules.append({"id": "R03_BUSYBOX_SUID", "pass": r03_ok, "detail": r03_detail})

    # R04: el03-runtime-service must have bounded log rotation
    svc = cat_file(image, "/usr/bin/el03-runtime-service")
    r04_ok = False
    r04_detail = "missing /usr/bin/el03-runtime-service"
    if svc is not None:
        has_rotation = ("EL03_LOG_MAX_BYTES" in svc or "stat -c" in svc or "wc -c" in svc) and ".1" in svc
        r04_ok = has_rotation
        r04_detail = "bounded log rotation present" if has_rotation else "unbounded >> log append without rotation"
    rules.append({"id": "R04_SERVICE_LOG_ROTATION", "pass": r04_ok, "detail": r04_detail})

    # R05: inode permissions (no NTFS 777 artifacts)
    root_mode = stat_mode(image, "/root")
    inittab_mode = stat_mode(image, "/etc/inittab")
    ww = list_world_writable(image, ["/etc", "/bin", "/usr/bin", "/sbin"])
    r05_ok = shadow_mode == 0o600 and root_mode == 0o700 and inittab_mode == 0o644 and len(ww) == 0
    r05_detail = (
        f"shadow={oct(shadow_mode) if shadow_mode is not None else 'none'}, "
        f"root={oct(root_mode) if root_mode is not None else 'none'}, "
        f"inittab={oct(inittab_mode) if inittab_mode is not None else 'none'}, "
        f"world_writable={len(ww)}"
    )
    rules.append({"id": "R05_INODE_PERMISSIONS", "pass": r05_ok, "detail": r05_detail})

    # R06: no UID-0 alias accounts and non-root accounts have disabled shells
    passwd_txt = cat_file(image, "/etc/passwd")
    r06_ok = False
    r06_detail = "missing /etc/passwd"
    if passwd_txt is not None:
        uid0_users: List[str] = []
        bad_shells: List[str] = []
        for ln in passwd_txt.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(":")
            if len(parts) >= 7:
                uname, uid_s, shell = parts[0], parts[2], parts[6]
                if uid_s == "0":
                    uid0_users.append(uname)
                elif shell not in ("/bin/false", "/sbin/nologin"):
                    bad_shells.append(f"{uname}:{shell}")
        r06_ok = uid0_users == ["root"] and len(bad_shells) == 0
        r06_detail = f"uid0={uid0_users}, bad_nonroot_shells={len(bad_shells)}"
    rules.append({"id": "R06_NO_UID0_ALIAS", "pass": r06_ok, "detail": r06_detail})

    # R07: /etc/fstab /tmp mount must enforce nosuid,nodev,noexec
    fstab_txt = cat_file(image, "/etc/fstab")
    r07_ok = False
    r07_detail = "missing /etc/fstab"
    if fstab_txt is not None:
        tmp_opts: List[str] = []
        for ln in fstab_txt.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            cols = s.split()
            if len(cols) >= 4 and cols[1] == "/tmp":
                tmp_opts = cols[3].split(",")
                break
        req = ("nosuid", "nodev", "noexec")
        missing = [o for o in req if o not in tmp_opts]
        r07_ok = len(tmp_opts) > 0 and len(missing) == 0
        r07_detail = f"/tmp opts={','.join(tmp_opts) if tmp_opts else 'none'}"
    rules.append({"id": "R07_FSTAB_HARDENED_MOUNTS", "pass": r07_ok, "detail": r07_detail})

    passed = sum(1 for r in rules if r["pass"])
    findings = len(rules) - passed
    return {
        "schema": "arm64_lab.ext4_audit/1",
        "image": os.path.basename(image),
        "total_rules": len(rules),
        "passed_count": passed,
        "findings_count": findings,
        "verdict": "pass" if findings == 0 else "fail",
        "rules": rules,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Static debugfs auditor for ext4 rootfs")
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    res = audit_image(args.image)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(res, fh, indent=2)
    else:
        print(json.dumps(res, indent=2))
    return 0 if res["findings_count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
