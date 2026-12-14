#!/usr/bin/env python3
"""
pack_ota_bundle.py — Security-gated & HMAC-SHA256 signed OTA bundle packager.

Enforces:
  1) e2fsck -fn clean filesystem check
  2) audit_ext4.py 7-rule security gate (0 findings required)
  3) SHA-256 + HMAC-SHA256 manifest generation
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(REPO_ROOT / "rootfs") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rootfs"))

from audit_ext4 import audit_image  # noqa: E402


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def pack_bundle(
    image: Path,
    version: str,
    key_bytes: bytes,
    out_dir: Path,
    name_prefix: str,
) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1) e2fsck -fn gate
    fsck = subprocess.run(
        ["/usr/sbin/e2fsck", "-fn", str(image)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if fsck.returncode != 0:
        return {
            "accepted": False,
            "reason": "e2fsck_failed",
            "stderr": fsck.stderr.strip(),
        }

    # 2) 7-rule debugfs security gate
    audit = audit_image(str(image))
    if audit["findings_count"] != 0:
        return {
            "accepted": False,
            "reason": "security_gate_rejected",
            "findings_count": audit["findings_count"],
            "audit": audit,
        }

    bundle_img = out_dir / f"{name_prefix}.ext4"
    manifest_path = out_dir / f"{name_prefix}.manifest"
    shutil.copy2(image, bundle_img)

    size = bundle_img.stat().st_size
    digest = sha256_file(bundle_img)
    canonical = f"version={version}\nsize={size}\nsha256={digest}\n".encode("utf-8")
    mac = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()

    manifest_path.write_text(
        f"version={version}\n"
        f"size={size}\n"
        f"sha256={digest}\n"
        f"hmac_sha256={mac}\n",
        encoding="utf-8",
    )

    return {
        "accepted": True,
        "version": version,
        "size": size,
        "sha256": digest,
        "hmac_sha256": mac,
        "image_path": str(bundle_img),
        "manifest_path": str(manifest_path),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--name", default="ota_bundle")
    ap.add_argument("--key", default="ARM64_EDGE_LAB_HMAC_KEY_2026")
    ap.add_argument("--out-json", default=None)
    args = ap.parse_args()

    res = pack_bundle(
        image=Path(args.image),
        version=args.version,
        key_bytes=args.key.encode("utf-8"),
        out_dir=Path(args.out_dir),
        name_prefix=args.name,
    )
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(res, indent=2))
    return 0 if res.get("accepted") else 1


if __name__ == "__main__":
    sys.exit(main())
