# Architecture — `arm64-edge-os-lab`

## 1. 4-Partition GPT Disk & Stage-1 `pivot_root` Boot Chain

```mermaid
flowchart TB
  K["Linux 6.12.27 Image<br/>root=/dev/vda1 init=/sbin/bootselect"] --> BS["Stage-1 PID 1: /sbin/bootselect"]
  BS -->|"1. cleanup *.tmp.*"| ENV["/bootstate/boot_env.kv"]
  ENV -->|"pending_slot != none & attempts_left > 0"| TRY["Decrement attempts_left<br/>boot_target = pending_slot"]
  ENV -->|"pending_slot != none & attempts_left == 0"| RB["AUTO_ROLLBACK<br/>active_slot = fallback_slot<br/>rollback_count += 1"]
  ENV -->|"pending_slot == none"| ACT["boot_target = active_slot"]
  TRY & RB & ACT --> MNT["mount /dev/vda2 or /dev/vda3 -> /mnt/newroot<br/>MS_MOVE /dev -> /mnt/newroot/dev<br/>SYS_pivot_root(., mnt/bootctrl)"]
  MNT --> INIT["execv /sbin/init (BusyBox PID 1)"]
```

## 2. A/B OTA State Machine & True-Reboot Rollback

```mermaid
stateDiagram-v2
  [*] --> ActiveA: boot_env.kv (active=A, pending=none)
  ActiveA --> StagedB: ota-ctl stage (SHA-256 + HMAC + 0xEF53 OK, attempts_left=3)
  StagedB --> TryB: reboot -f -> bootselect (attempts_left 3->2->1->0)
  TryB --> CommittedB: S90ota-health OK -> ota-ctl commit
  TryB --> TryB: S90ota-health FAIL -> reboot -f (attempts_left > 0)
  TryB --> AutoRollbackA: attempts_left == 0 -> bootselect AUTO_ROLLBACK
  AutoRollbackA --> ActiveA: Slot A boots healthy (rollback_count=1)
```

## 3. Kernel & Userspace Debug Architecture

- **Kernel GDB Stub (`debug/gdb_stub_lab.py`)**: Connects over TCP to QEMU `-gdb tcp:127.0.0.1:<port>`, resolves kernel VAs from `System.map` (`CONFIG_RANDOMIZE_BASE` is off), sets `Z0` software breakpoints on `ksys_sync` and `panic`, reads `g` registers + `m` guest memory, and unwinds `x29` frame-pointer chains.
- **Userspace Core Dump (`debug/coredump_lab.py`)**: Sets `/proc/sys/kernel/core_pattern=/data/cores/core.%e.%p`, runs `ega-gateway fault-crash --mode null-deref`, extracts the ELF64 core from `/dev/vda4` via `debugfs`, parses `NT_PRSTATUS` (`si_signo=11`, `pc`, `x30`, `x29`), and resolves frames via `aarch64-*-addr2line` against `ega-gateway.debug`.
- **Runtime Syscall Tracing (`guest/tools/mini-strace.c`)**: Uses `ptrace(PTRACE_SYSCALL)` + `PTRACE_GETREGSET(NT_PRSTATUS)` on AArch64 (`x8` syscall number, `x0` return value) to emit per-syscall counts and microsecond durations in JSON.
