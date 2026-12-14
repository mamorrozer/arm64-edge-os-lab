# Reproduction Guide

## Prerequisites (WSL2 Ubuntu 22.04 / Linux)

- `build-essential`, `cmake`, `python3`, `python3-pytest`, `e2fsprogs` (`debugfs`, `mke2fs`, `e2fsck`), `fdisk` (`sfdisk`)
- For full ARM64 QEMU mode: `qemu-system-aarch64`, ARM64 cross-compiler (`aarch64-buildroot-linux-gnu-gcc` or `aarch64-linux-gnu-gcc`), prebuilt ARM64 `Image` + `System.map` + BusyBox base rootfs (auto-detected by `scripts/detect_env.sh`).

## Full End-to-End Run (Real ARM64 QEMU)

```bash
bash scripts/run_all.sh
cd evidence/latest && sha256sum -c SHA256SUMS
```

From Windows PowerShell:

```powershell
.\scripts\run_from_windows.ps1
```

## Host-Only CI Mode

```bash
bash scripts/run_all.sh --host-only
```
