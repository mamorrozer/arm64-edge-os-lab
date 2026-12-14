# ARM64 Edge OS Lab — Evidence Report

- **Overall Verdict**: `PASS` (`mode=full`)
- **Host**: `Linux-6.18.33.2-microsoft-standard-WSL2-x86_64-with-glibc2.35`
- **ARM64 Cross-Compiler**: `aarch64-buildroot-linux-gnu-gcc.br_real (Buildroot 2025.02.20) 13.4.0`
- **Git Commit**: `54f96f5`

## Key Verified Metrics

| Domain | Metric | Value |
|---|---|---|
| **Host C11 Build & CTest** | Unit Tests Passed | `6/6` |
| **ARM64 Cross-Build** | AArch64 ELF Binaries | `4` (bootselect static: `True`) |
| **Ext4 Static Audit** | Baseline -> Hardened Findings | `6/7 -> 0/7` |
| **M1 Real QEMU Boot** | Boot & Service Checks | `12/12` |
| **M2 Real A/B OTA E2E** | QEMU Dual-Slot & Rollback Scenarios | `5/5` |
| **M3A Kernel GDB Stub** | Breakpoint & Panic Experiments | `2/2` |
| **M3B Core Dump Analysis** | Signal / Symbolized Frames | `SIG11` / `5` frames |
| **M3C Observability** | `mini-strace` Syscalls Captured | `38` total (`18` unique) |

## Evidence Integrity

- `evidence/latest/summary.json` + per-stage JSONs hashed in `evidence/latest/SHA256SUMS`.
- Verify via: `cd evidence/latest && sha256sum -c SHA256SUMS`.
