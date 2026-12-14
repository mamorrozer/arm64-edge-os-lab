#!/usr/bin/env python3
"""
gdb_rsp_client.py — Zero-dependency GDB Remote Serial Protocol (RSP) TCP client
for QEMU AArch64 `-gdb tcp:...` + `System.map` symbol resolution & FP unwinding.
"""
from __future__ import annotations

import bisect
import socket
import struct
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class KernelSymbolTable:
    def __init__(self, system_map_path: str | Path) -> None:
        self.addrs: List[int] = []
        self.names: List[str] = []
        self.by_name: Dict[str, int] = {}
        entries: List[Tuple[int, str]] = []
        with open(system_map_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.strip().split()
                if len(parts) < 3:
                    continue
                try:
                    addr = int(parts[0], 16)
                except ValueError:
                    continue
                name = parts[2]
                entries.append((addr, name))
                if name not in self.by_name:
                    self.by_name[name] = addr
        entries.sort(key=lambda x: x[0])
        self.addrs = [e[0] for e in entries]
        self.names = [e[1] for e in entries]

    def lookup(self, name: str) -> Optional[int]:
        return self.by_name.get(name)

    def resolve(self, addr: int) -> str:
        idx = bisect.bisect_right(self.addrs, addr) - 1
        if idx < 0:
            return f"0x{addr:016x}"
        base = self.addrs[idx]
        off = addr - base
        if off > 0x100000:
            return f"0x{addr:016x}"
        return f"{self.names[idx]}+0x{off:x}"


def rsp_checksum(payload: str) -> str:
    return f"{sum(payload.encode('ascii')) & 0xff:02x}"


def rsp_packet(payload: str) -> bytes:
    return f"${payload}#{rsp_checksum(payload)}".encode("ascii")


class GdbRspClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 1234) -> None:
        self.host = host
        self.port = port
        self.sock: Optional[socket.socket] = None
        self.buf = bytearray()

    def connect(self, timeout: float = 15.0) -> None:
        deadline = time.monotonic() + timeout
        last_err: Optional[OSError] = None
        while time.monotonic() < deadline:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(5.0)
                s.connect((self.host, self.port))
                self.sock = s
                # Initial handshake
                self.command("qSupported:multiprocess+;hwbreak+;swbreak+")
                return
            except OSError as exc:
                last_err = exc
                s.close()
                time.sleep(0.1)
        raise TimeoutError(f"Cannot connect to QEMU GDB stub {self.host}:{self.port}: {last_err}")

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _recv_packet(self, timeout: float = 10.0) -> str:
        assert self.sock is not None
        self.sock.settimeout(timeout)
        deadline = time.monotonic() + timeout
        while True:
            dollar = self.buf.find(b"$")
            if dollar >= 0:
                hash_idx = self.buf.find(b"#", dollar + 1)
                if hash_idx >= 0 and len(self.buf) >= hash_idx + 3:
                    payload = bytes(self.buf[dollar + 1:hash_idx]).decode("ascii", errors="replace")
                    del self.buf[:hash_idx + 3]
                    self.sock.sendall(b"+")
                    return payload
            if time.monotonic() > deadline:
                raise TimeoutError("Timed out waiting for GDB RSP packet")
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("GDB stub closed connection")
            self.buf.extend(chunk)

    def command(self, payload: str, timeout: float = 10.0) -> str:
        assert self.sock is not None
        self.sock.sendall(rsp_packet(payload))
        return self._recv_packet(timeout=timeout)

    def halt(self, timeout: float = 10.0) -> str:
        assert self.sock is not None
        self.sock.sendall(b"\x03")
        return self._recv_packet(timeout=timeout)

    def continue_wait(self, timeout: float = 20.0) -> str:
        assert self.sock is not None
        self.sock.sendall(rsp_packet("c"))
        return self._recv_packet(timeout=timeout)

    def continue_nowait(self) -> None:
        assert self.sock is not None
        self.sock.sendall(rsp_packet("c"))

    def set_sw_breakpoint(self, addr: int) -> None:
        resp = self.command(f"Z0,{addr:x},4")
        if resp != "OK":
            raise RuntimeError(f"Failed to set breakpoint at 0x{addr:x}: {resp}")

    def remove_sw_breakpoint(self, addr: int) -> None:
        resp = self.command(f"z0,{addr:x},4")
        if resp != "OK":
            raise RuntimeError(f"Failed to remove breakpoint at 0x{addr:x}: {resp}")

    def read_registers(self) -> Dict[str, int]:
        hex_str = self.command("g")
        raw = bytes.fromhex(hex_str)
        # QEMU AArch64 `g` packet: x0..x30 (31*8), sp (8), pc (8), cpsr (4) = 268 bytes
        regs: Dict[str, int] = {}
        for i in range(31):
            if (i + 1) * 8 <= len(raw):
                regs[f"x{i}"] = struct.unpack_from("<Q", raw, i * 8)[0]
        if 32 * 8 <= len(raw):
            regs["sp"] = struct.unpack_from("<Q", raw, 31 * 8)[0]
        if 33 * 8 <= len(raw):
            regs["pc"] = struct.unpack_from("<Q", raw, 32 * 8)[0]
        if 33 * 8 + 4 <= len(raw):
            regs["cpsr"] = struct.unpack_from("<I", raw, 33 * 8)[0]
        return regs

    def read_memory(self, addr: int, length: int) -> bytes:
        out = bytearray()
        off = 0
        while off < length:
            chunk = min(256, length - off)
            resp = self.command(f"m{addr + off:x},{chunk:x}")
            if resp.startswith("E"):
                raise RuntimeError(f"Memory read error at 0x{addr + off:x}: {resp}")
            out.extend(bytes.fromhex(resp))
            off += chunk
        return bytes(out)

    def read_u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read_memory(addr, 8))[0]

    def read_cstring(self, addr: int, max_len: int = 160) -> str:
        raw = self.read_memory(addr, max_len)
        nul = raw.find(b"\x00")
        if nul >= 0:
            raw = raw[:nul]
        return raw.decode("utf-8", errors="replace")

    def unwind_arm64_fp(
        self,
        regs: Dict[str, int],
        symtab: KernelSymbolTable,
        max_frames: int = 12,
    ) -> List[Dict[str, str]]:
        frames: List[Dict[str, str]] = [
            {"pc": f"0x{regs['pc']:016x}", "symbol": symtab.resolve(regs["pc"])}
        ]
        if "x30" in regs and regs["x30"] >= 0xffff000000000000:
            frames.append({"pc": f"0x{regs['x30']:016x}", "symbol": symtab.resolve(regs["x30"])})

        fp = regs.get("x29", 0)
        seen = set()
        for _ in range(max_frames):
            if fp == 0 or fp in seen or (fp & 0x7) != 0 or fp < 0xffff000000000000:
                break
            seen.add(fp)
            try:
                next_fp = self.read_u64(fp)
                saved_lr = self.read_u64(fp + 8)
            except Exception:
                break
            if saved_lr < 0xffff000000000000:
                break
            frames.append({"pc": f"0x{saved_lr:016x}", "symbol": symtab.resolve(saved_lr)})
            fp = next_fp
        return frames
