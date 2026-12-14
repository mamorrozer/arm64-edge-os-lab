# Evidence & Hardware Boundaries

This project enforces strict separation between **what is proven in real ARM64 QEMU + virtual GPT disk** and **what requires physical embedded hardware**.

| Domain | Verified in Real ARM64 QEMU / WSL2 | NOT Verified (Physical Hardware Boundary) |
|---|---|---|
| **ARM64 Boot & Rootfs** | Real Linux 6.12.27 `aarch64` kernel boot in `qemu-system-aarch64`, Stage-1 `/sbin/bootselect` `SYS_pivot_root` from `/dev/vda1` to `/dev/vda2` or `/dev/vda3`, 7-rule `debugfs` static security audit (`0/7` findings), `askfirst` + SHA-512 `/etc/shadow`, `nosuid,nodev,noexec` `/tmp`, BusyBox `init` respawn & `/data` persistence | Real hardware SoC BootROM / SPL / U-Boot SPI/eMMC/NAND initialization, physical UART electrical levels, secure boot eFuse/TrustZone |
| **Dual-Slot A/B OTA** | 112 MiB 4-partition GPT virtual disk, SHA-256 + HMAC-SHA256 + `0xEF53` validation, live `wget` over SLIRP `10.0.2.2`, true guest `reboot -f` across 3 failed Slot B boots -> automatic rollback to Slot A, QEMU `SIGKILL` orphan cleanup & recovery | Physical power-loss mid-erase on NAND/eMMC Flash Translation Layer (FTL), hardware watchdog timer reset (WDT) |
| **Gateway & Protocols** | C11 strict build + ASan/UBSan + CTest (`6/6`), live `ega-gateway serve` HTTP `/health` & `/metrics` via QEMU `hostfwd` | Physical RS-485 DE/RE transceiver turnaround, industrial EMI/noise, physical multi-drop wiring |
| **Kernel & Runtime Debug** | Live QEMU `-gdb` RSP breakpoint at `ksys_sync` & `panic` + `x29` frame-pointer unwind + `System.map` resolution; real ARM64 `SIGSEGV` ELF64 core dump `NT_PRSTATUS` + `addr2line`; `mini-strace` `PTRACE_SYSCALL` + `/proc` telemetry | JTAG/SWD hardware probe debugging, ETM/CoreSight hardware trace, Valgrind on physical ARM64 board |
