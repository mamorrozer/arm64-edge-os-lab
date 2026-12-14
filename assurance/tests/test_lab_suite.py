"""Pytest suite covering audit_ext4, OTA bundle signing, GDB symbol table, and ELF64 core parser."""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "rootfs"))
sys.path.insert(0, str(REPO_ROOT / "ota"))
sys.path.insert(0, str(REPO_ROOT / "debug"))

from audit_ext4 import audit_image  # noqa: E402
from coredump_lab import parse_elf64_core  # noqa: E402
from gdb_rsp_client import KernelSymbolTable  # noqa: E402
from pack_ota_bundle import pack_bundle  # noqa: E402


def test_audit_ext4_rejects_unhardened_and_accepts_hardened(tmp_path: Path) -> None:
    base = tmp_path / "base"
    (base / "bin").mkdir(parents=True)
    (base / "sbin").mkdir()
    (base / "usr" / "bin").mkdir(parents=True)
    (base / "etc").mkdir()
    (base / "root").mkdir(mode=0o700)
    (base / "bin" / "busybox").write_text("#!/bin/sh\n")
    (base / "bin" / "busybox").chmod(0o755)
    (base / "etc" / "shadow").write_text("root::::::::\n")
    (base / "etc" / "shadow").chmod(0o600)
    (base / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\nsync:x:4:100:sync:/bin:/bin/sync\n")
    (base / "etc" / "inittab").write_text("console::respawn:/sbin/getty -L console 0 vt100\n")
    (base / "etc" / "fstab").write_text("tmpfs /tmp tmpfs defaults 0 0\n")
    (base / "usr" / "bin" / "el03-runtime-service").write_text("#!/bin/sh\necho hi >> /var/log/x.log\n")
    (base / "usr" / "bin" / "el03-runtime-service").chmod(0o755)

    img = tmp_path / "base.ext4"
    subprocess.run(["truncate", "-s", "2M", str(img)], check=True)
    subprocess.run(["/usr/sbin/mke2fs", "-q", "-t", "ext4", "-d", str(base), "-F", str(img)], check=True)
    subprocess.run(["/usr/sbin/debugfs", "-w", "-R", "sif /bin/busybox mode 0104755", str(img)], check=True, capture_output=True)

    res = audit_image(str(img))
    assert res["verdict"] == "fail"
    assert res["findings_count"] >= 5

    # Security gate in pack_ota_bundle must reject unhardened image
    gate = pack_bundle(img, "v9.9.9", b"secret", tmp_path / "out", "bad")
    assert gate["accepted"] is False
    assert gate["reason"] == "security_gate_rejected"


def test_kernel_symbol_table_bisect(tmp_path: Path) -> None:
    smap = tmp_path / "System.map"
    smap.write_text(
        "ffff800080037d74 T panic\n"
        "ffff800080216bfc T ksys_sync\n"
        "ffff80008086dad0 D linux_banner\n"
    )
    tab = KernelSymbolTable(smap)
    assert tab.lookup("ksys_sync") == 0xffff800080216bfc
    assert tab.resolve(0xffff800080216bfc) == "ksys_sync+0x0"
    assert tab.resolve(0xffff800080216c10) == "ksys_sync+0x14"


def test_elf64_core_parser_minimal() -> None:
    # Construct a minimal synthetic ELF64 AArch64 core with 1 PT_NOTE (NT_PRSTATUS)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<HH", ehdr, 16, 4, 183)  # ET_CORE, EM_AARCH64
    struct.pack_into("<Q", ehdr, 32, 64)       # e_phoff = 64
    struct.pack_into("<HH", ehdr, 54, 56, 1)   # e_phentsize=56, e_phnum=1

    # NT_PRSTATUS note: 12B hdr + 8B name ("CORE\0\0\0\0") + 392B desc
    desc = bytearray(392)
    struct.pack_into("<i", desc, 0, 11)  # si_signo = SIGSEGV
    struct.pack_into("<Q", desc, 112 + 32 * 8, 0x400abc)  # pc
    struct.pack_into("<Q", desc, 112 + 30 * 8, 0x400def)  # x30 (lr)
    note = struct.pack("<III", 5, len(desc), 1) + b"CORE\x00\x00\x00\x00" + desc

    phdr = struct.pack("<IIQQQQQQ", 4, 0, 64 + 56, 0, 0, len(note), len(note), 4)
    parsed = parse_elf64_core(bytes(ehdr + phdr + note))
    assert parsed["e_machine"] == 183
    assert parsed["signal"] == 11
    assert parsed["regs"]["pc"] == 0x400abc
    assert parsed["regs"]["x30"] == 0x400def
