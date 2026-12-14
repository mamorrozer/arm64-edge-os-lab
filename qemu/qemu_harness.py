#!/usr/bin/env python3
"""
qemu_harness.py — Reusable QEMU AArch64 guest runner & serial session manager.
"""
from __future__ import annotations

import os
import re
import select
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional


def find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def detect_env(repo_root: Path) -> Dict[str, str]:
    out = subprocess.check_output(
        ["bash", str(repo_root / "scripts" / "detect_env.sh")],
        text=True,
    )
    env: Dict[str, str] = {}
    for line in out.splitlines():
        m = re.match(r'^export\s+([A-Z0-9_]+)="(.*)"$', line.strip())
        if m:
            env[m.group(1)] = m.group(2)
    return env


class QemuGuestSession:
    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        serial_path: Path,
        raw_log_path: Path,
    ) -> None:
        self.proc = proc
        self.serial_path = serial_path
        self.raw_log_path = raw_log_path
        self.raw = raw_log_path.open("ab")
        self.sock: Optional[socket.socket] = None
        self.pending = bytearray()
        self.all_output = bytearray()
        self.commands: List[Dict[str, object]] = []

    def connect(self, timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        last_err: Optional[OSError] = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited before serial connect: rc={self.proc.returncode}")
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(0.5)
                s.connect(str(self.serial_path))
                s.setblocking(False)
                self.sock = s
                return
            except OSError as exc:
                last_err = exc
                s.close()
                time.sleep(0.1)
        raise TimeoutError(f"Serial socket {self.serial_path} not ready: {last_err}")

    def _read(self, timeout: float) -> None:
        if self.sock is None:
            self.connect(timeout)
        assert self.sock is not None
        ready, _, _ = select.select([self.sock], [], [], min(timeout, 0.2))
        if not ready:
            return
        try:
            data = self.sock.recv(65536)
        except BlockingIOError:
            return
        if not data:
            self.sock.close()
            self.sock = None
            return
        self.raw.write(data)
        self.raw.flush()
        self.pending.extend(data)
        self.all_output.extend(data)

    def drain(self, duration: float = 0.2) -> bytes:
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            self._read(0.05)
        out = bytes(self.pending)
        self.pending.clear()
        return out

    def wait_for(self, token: bytes, timeout: float = 60.0) -> bytes:
        deadline = time.monotonic() + timeout
        while True:
            idx = self.pending.find(token)
            if idx >= 0:
                end = idx + len(token)
                out = bytes(self.pending[:end])
                del self.pending[:end]
                return out
            if self.proc.poll() is not None:
                tail = bytes(self.pending[-1000:])
                raise RuntimeError(
                    f"QEMU exited (rc={self.proc.returncode}) while waiting for {token!r}; tail={tail!r}"
                )
            rem = deadline - time.monotonic()
            if rem <= 0:
                tail = bytes(self.pending[-2000:])
                raise TimeoutError(f"Timeout waiting for {token!r}; tail={tail!r}")
            self._read(rem)

    def wait_for_any(self, tokens: List[bytes], timeout: float = 60.0) -> tuple[bytes, bytes]:
        deadline = time.monotonic() + timeout
        while True:
            best_idx = -1
            best_tok = b""
            for tok in tokens:
                idx = self.pending.find(tok)
                if idx >= 0 and (best_idx < 0 or idx < best_idx):
                    best_idx = idx
                    best_tok = tok
            if best_idx >= 0:
                end = best_idx + len(best_tok)
                out = bytes(self.pending[:end])
                del self.pending[:end]
                return best_tok, out
            if self.proc.poll() is not None:
                tail = bytes(self.pending[-1000:])
                raise RuntimeError(
                    f"QEMU exited (rc={self.proc.returncode}) waiting for {tokens!r}; tail={tail!r}"
                )
            rem = deadline - time.monotonic()
            if rem <= 0:
                tail = bytes(self.pending[-2000:])
                raise TimeoutError(f"Timeout waiting for {tokens!r}; tail={tail!r}")
            self._read(rem)

    def send(self, data: bytes) -> None:
        if self.sock is None:
            self.connect(10.0)
        assert self.sock is not None
        self.sock.sendall(data)

    def login(
        self,
        password: str = "Arm64Edge!2026",
        timeout: float = 90.0,
        after_console_ready: bool = False,
    ) -> bytes:
        if after_console_ready:
            self.send(b"\n")
            tok, pre = self.wait_for_any(
                [b"Please press Enter to activate this console.", b"login:"],
                timeout=timeout,
            )
            if tok.startswith(b"Please press Enter"):
                self.send(b"\n")
                pre += self.wait_for(b"login:", timeout=30.0)
        else:
            tok, pre = self.wait_for_any(
                [b"Please press Enter to activate this console.", b"login:"],
                timeout=timeout,
            )
            if tok.startswith(b"Please press Enter"):
                self.send(b"\n")
                pre += self.wait_for(b"login:", timeout=30.0)
        self.send(b"root\n")
        tok2, mid = self.wait_for_any([b"Password:", b"# "], timeout=20.0)
        if tok2 == b"Password:":
            self.send(password.encode("utf-8") + b"\n")
            self.wait_for(b"# ", timeout=20.0)
        self.send(b"stty -echo\n")
        self.wait_for(b"# ", timeout=10.0)
        return pre + mid

    def command(self, name: str, body: str, timeout: float = 45.0, check: bool = True) -> tuple[int, str]:
        begin = f"__LAB_{name}_BEGIN__"
        end = f"__LAB_{name}_END__"
        cmd = f"printf '\\n{begin}\\n'; {body}; rc=$?; printf '\\nRC=%s\\n{end}\\n' \"$rc\"\n"
        self.send(cmd.encode("utf-8"))
        data = self.wait_for(end.encode("utf-8"), timeout=timeout)
        text = data.decode("utf-8", errors="replace")
        m = re.search(r"RC=(\d+)", text)
        rc = int(m.group(1)) if m else 255
        bidx = text.find(begin)
        if bidx >= 0:
            text_body = text[bidx + len(begin):]
        else:
            text_body = text
        self.commands.append({"name": name, "rc": rc})
        if check and rc != 0:
            raise RuntimeError(f"Guest command {name} failed (rc={rc}): {text_body[-1200:]}")
        return rc, text_body

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if not self.raw.closed:
            self.raw.close()


def launch_qemu(
    qemu_bin: str,
    kernel_img: str,
    disk_img: Path,
    serial_sock: Path,
    qemu_log: Path,
    hostfwd_port: Optional[int] = None,
    gdb_port: Optional[int] = None,
    paused: bool = False,
    append: str = "rootwait root=/dev/vda1 rw console=ttyAMA0,115200 init=/sbin/bootselect",
) -> subprocess.Popen[bytes]:
    if serial_sock.exists():
        serial_sock.unlink()

    netdev = "user,id=net0"
    if hostfwd_port is not None:
        netdev += f",hostfwd=tcp:127.0.0.1:{hostfwd_port}-:18080"

    cmd = [
        qemu_bin,
        "-machine", "virt",
        "-cpu", "cortex-a53",
        "-smp", "1",
        "-m", "512M",
        "-accel", "tcg,thread=single",
        "-kernel", kernel_img,
        "-append", append,
        "-netdev", netdev,
        "-device", "virtio-net-device,netdev=net0",
        "-drive", f"if=none,id=drv0,file={disk_img},format=raw",
        "-device", "virtio-blk-device,drive=drv0",
        "-display", "none",
        "-monitor", "none",
        "-serial", f"unix:{serial_sock},server=on,wait=off",
    ]
    if gdb_port is not None:
        cmd.extend(["-gdb", f"tcp:127.0.0.1:{gdb_port}"])
    if paused:
        cmd.append("-S")

    log_fh = qemu_log.open("ab")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        close_fds=True,
        start_new_session=True,
    )
    log_fh.close()
    return proc


def shutdown_qemu(
    proc: subprocess.Popen[bytes],
    session: Optional[QemuGuestSession] = None,
    timeout: float = 20.0,
) -> str:
    if proc.poll() is not None:
        return "already_exited"
    if session is not None:
        try:
            session.send(b"sync; poweroff -f\n")
            proc.wait(timeout=timeout)
            return "guest_poweroff" if proc.returncode == 0 else "guest_exit_nonzero"
        except Exception:
            pass
    if proc.poll() is not None:
        return "already_exited"
    try:
        proc.terminate()
        proc.wait(timeout=5.0)
        return "sigterm"
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)
        return "sigkill"
