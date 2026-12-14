# ARM64 Edge OS Lab (`arm64-edge-os-lab`)

An end-to-end **ARM64 Embedded Linux System Hardening, Real Dual-Slot A/B OTA with True-Reboot Rollback, and Kernel/Runtime Observability** laboratory running on real `aarch64` Linux 6.12.27 under `qemu-system-aarch64` (`-machine virt`).

## Architecture Overview

```mermaid
flowchart LR
  subgraph Host["WSL2 / Linux Host"]
    Cross["aarch64 GCC 13.4.0<br/>(-O2 -g -fno-omit-frame-pointer)"]
    Audit["audit_ext4.py<br/>(7-rule debugfs gate)"]
    Pack["pack_ota_bundle.py<br/>(SHA-256 + HMAC-SHA256)"]
    GDB["gdb_stub_lab.py<br/>(GDB RSP + System.map)"]
    Core["coredump_lab.py<br/>(ELF64 + addr2line)"]
  end

  subgraph Disk["112 MiB GPT Virtual Disk (/dev/vda)"]
    P1["vda1: BOOTCTRL (8 MiB)<br/>/sbin/bootselect + boot_env.kv"]
    P2["vda2: ROOTFS_A (20 MiB)<br/>Hardened ext4 (v1.0.0)"]
    P3["vda3: ROOTFS_B (20 MiB)<br/>Hardened ext4 (v2.0.0)"]
    P4["vda4: DATA (56 MiB)<br/>/data/{gateway,ota,cores,observability}"]
  end

  subgraph Guest["QEMU AArch64 (Linux 6.12.27)"]
    S1["Stage 1 PID 1: /sbin/bootselect<br/>attempts_left / AUTO_ROLLBACK / pivot_root"]
    S2["Stage 2 PID 1: BusyBox init<br/>askfirst getty + ega-gateway serve (:18080)"]
    H["S90ota-health<br/>commit OR reboot -f"]
    ST["mini-strace<br/>ptrace(PTRACE_SYSCALL)"]
  end

  Cross --> P1 & P2 & P3
  Audit --> Pack --> Guest
  P1 --> S1 -->|"pivot_root"| S2
  S2 --> H -->|"bad slot -> reboot -f"| S1
  GDB -.->|"TCP RSP (-gdb)"| Guest
  P4 --> Core
  ST --> P4
```

## Core Capabilities

1. **Cross-Compiled ARM64 Gateway & Hardened Rootfs (`Milestone 1`)**
   - `ega-gateway` (C11, Modbus RTU + HTTP `/health` & `/metrics` + `fault-crash` diagnostic mode).
   - 7-rule static `debugfs` security auditor (`rootfs/audit_ext4.py`): catches `6/7` findings on baseline rootfs and enforces `0/7` findings on hardened rootfs (SHA-512 `/etc/shadow`, `askfirst` serial getty, non-SUID BusyBox, bounded log rotation, strict inode modes, no non-root shells/UID-0 aliases, `nosuid,nodev,noexec` `/tmp`).
2. **Real GPT Dual-Slot A/B OTA & True-Reboot Auto-Rollback (`Milestone 2`)**
   - Stage-1 `/sbin/bootselect` (`PID 1` on `/dev/vda1`) manages `boot_env.kv` (`active_slot`, `pending_slot`, `fallback_slot`, `attempts_left`, `rollback_count`) and executes `SYS_pivot_root` into `/dev/vda2` (Slot A) or `/dev/vda3` (Slot B).
   - 5 real ARM64 QEMU E2E scenarios: `S1` happy A->B upgrade + commit, `S2` bit-flipped & forged-HMAC rejection, `S3` bad Slot B triggering 3 real `reboot -f` cycles + automatic rollback to Slot A, `S4` `SIGKILL` power-cut orphan recovery, `S5` unhardened image security gate rejection.
3. **Kernel-Level Debugging & Runtime Observability (`Milestone 3`)**
   - `debug/gdb_stub_lab.py`: live QEMU GDB RSP attach (`ksys_sync` breakpoint + ARM64 frame-pointer unwind) and real `init=/bin/true` kernel panic interception (`panic()` breakpoint + `x0` message read + serial `Call trace:` decode).
   - `debug/coredump_lab.py`: guest `SIGSEGV` core dump capture on `/dev/vda4`, ELF64 `NT_PRSTATUS` register extraction, and `aarch64-*-addr2line` symbolization.
   - `guest/tools/mini-strace.c` + `debug/observability_lab.py`: ARM64 `ptrace(PTRACE_SYSCALL)` syscall profiler + `/proc/<pid>/status` & `/proc/meminfo` telemetry.

## Quickstart

```bash
# Full real ARM64 QEMU + GPT A/B OTA + GDB/CoreDump/Strace pipeline (WSL2 / Linux):
bash scripts/run_all.sh

# Host + ARM64 cross-compile + synthetic ext4 audit (CI mode):
bash scripts/run_all.sh --host-only
```

See [docs/EVIDENCE_REPORT.md](docs/EVIDENCE_REPORT.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/EVIDENCE_BOUNDARIES.md](docs/EVIDENCE_BOUNDARIES.md), and [docs/REPRODUCE.md](docs/REPRODUCE.md).
