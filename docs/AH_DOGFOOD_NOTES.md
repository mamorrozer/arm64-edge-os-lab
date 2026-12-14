# AgentHub R9 Dogfooding Notes (`arm64-edge-os-lab`)

**Target**: `D:\AgentHub\personal-v051-r9\install\AgentHub_v0.5.1-preview-candidate\provider-setup.cmd` (`workflow-run`)  
**Project**: `D:\Projects\arm64-edge-os-lab` (C11 + ARM64 QEMU + A/B OTA + GDB/CoreDump)  
**Date**: 2026-12-14  
**Scope**: Objective engineering notes from an AI coding agent invoking AgentHub R9 end-to-end to run a cross-model Claude independent code review (`claude-sonnet-5-5-medium`) after `gemini-4-hydrogen-medium` staging.

---

## 1. Execution & Cost Metrics (Observed)

| Metric | Value | Notes |
|---|---|---|
| **Authorize (`--provider antigravity-cli --grant-launches 6 --hours 8`)** | `0` model requests, `<2s` | Issued `lease-0a8ce2b5e46cfc5d` once prerequisites passed |
| **Failed `workflow-run` (`UNAUTHENTICATED` timeout)** | `75.54s`, **spent `1` launch** | `agy.exe` OAuth timed out at 60s in headless child process; quota still decremented (`6 -> 5`) |
| **Successful `workflow-run` (total wall-clock)** | **`184.23s`** (`EXIT_CODE=0`) | `model_requests=2`, `budget_after.remaining=3/6` |
| **Stage 1 (`implement`, `gemini-4-hydrogen-medium`)** | `model_match=true` | `input=67,065`, `output=16,918`, `total=83,983` tokens (`outputs/audit_checklist.md`, 15,213 B) |
| **Stage 3 (`independent_review`, `claude-sonnet-5-5-medium`)** | `model_match=true` | `input=78,329`, `output=11,477`, `total=89,806` tokens (`outputs/review_report.md`, 10,645 B) |
| **Combined Token Usage (both stages)** | **`173,789` tokens** | Staging checklist + cross-family review |
| **Review Signal-to-Noise** | **High** | Caught genuine `ota_ctl.c` verify-then-use TOCTOU (`H1`), `pending_slot` re-stage / TryB overwrite (`M2`), `boot_env_load` silent parse failure (`M1`), `cmd_serve` blocking `recv` DoS (`M3`), `O_CREAT` on `--dev-a/--dev-b` (`M5`), fallback stale `pending_version` (`M6`), and demoted 2 false-CRITICAL `snprintf` findings (`H2`) |

---

## 2. Observed Friction Points (Prioritized)

### F1. `authorize` masks `DataRootRefusal` (`DATA_ROOT_PATH_CONFLICT`) as `QUICKSTART_REQUIRED` (High)
- **What happened**: The host PowerShell session had a stale `AGENTHUB_DATA_DIR` pointing to an older dev directory, conflicting with `<app_root>/config/data_root.json` (`D:\AgentHub\personal-v051-r9\data`).
- **Symptom**:
  - Running `provider-setup.cmd quickstart` surfaced the true root cause: `DataRootRefusal / DATA_ROOT_PATH_CONFLICT` with both conflicting paths.
  - Running `provider-setup.cmd authorize` **swallowed** `DataRootRefusal` and returned `"reason_code": "QUICKSTART_REQUIRED"`, `"reason_detail": "Run 'provider-setup.cmd quickstart' once first (Host Trust / pin / runtime probe missing)."`
- **Impact**: Wasted a full human-in-the-loop round-trip because `authorize` pointed to the wrong remediation instead of surfacing `DATA_ROOT_PATH_CONFLICT` or the exact failing prerequisite (`runtime_probe` 24h TTL expired vs `host_trust` vs `pin_ok`).
- **Recommendation**: Let `DataRootRefusal` propagate directly out of `authorize` / `run` / `workflow-run` without wrapping it as `QUICKSTART_REQUIRED`, and include a per-check breakdown (`host_trust_ok`, `pin_ok`, `runtime_probe_valid`) in `QUICKSTART_REQUIRED`.

### F2. `UNAUTHENTICATED` / `BLOCKED` pre-inference failure still consumes 1 launch from quota (High)
- **What happened**: `agy.exe` inside the isolated broker process was not yet authenticated (`reason_code: "UNAUTHENTICATED"`, 60s OAuth timeout, `total_tokens: 0`).
- **Symptom**: Despite `0` tokens used and `status: "BLOCKED"`, `budget_after.remaining` dropped from `6` to `5` (`spent: 1`).
- **Recommendation**:
  - Do not debit the launch ledger when `reason_code` is `UNAUTHENTICATED` / `PREFLIGHT_FAILED` / `0` tokens used, OR add a `0`-token auth-status check in `doctor` / `quickstart` before launching a billed workflow.

### F3. `workflow-run` has no `--review-only` mode and hardcodes the reviewer prompt (Medium)
- **What happened**: We only wanted an independent Claude review of 5 existing source/doc files, but `workflow-run` (`provider_cli.py`) forces `implement` -> (`verify`) -> `independent_review` and hardcodes `rev_prompt` ("Conduct an independent senior engineering review...").
- **Impact**:
  - Spent **2 launches** and **173,789 tokens** (`83,983` for Stage 1 + `89,806` for Stage 3) instead of 1 launch (~90k tokens).
  - Could not pass a custom `--review-prompt-file` directly to Claude; had to use Stage 1 to write `outputs/audit_checklist.md` as a bridge.
- **Recommendation**: Add `--review-only` (skip `implement`, run `independent_review` directly on `--input` files) and `--review-prompt-file` to `workflow-run` (or document `provider-setup.cmd run --model claude-sonnet-5-5-medium` as the official 1-launch review path).

### F4. Multi-file `--input` ergonomics & PowerShell quoting friction (Low-Medium)
- **What happened**: Passing 5 files required repeating `--input "<relpath>"` 5 times; there is no `--input-glob` or `--input-list` flag. Additionally, in PowerShell calling `.cmd` wrappers, `Remove-Item Env:AGENTHUB_DATA_DIR` was required per shell session whenever an earlier workspace had exported `AGENTHUB_DATA_DIR`.
- **Recommendation**: Support `--input-glob` / `--input-file-list` on `run` and `workflow-run`, and print the exact copy-pasteable `Remove-Item Env:...` hint when `DATA_ROOT_PATH_CONFLICT` occurs on Windows.

### F5. Non-interactive `TTY_REQUIRED` vs Agent-driven setup (Informational)
- **Observation**: `authorize` correctly requires an interactive TTY (`_require_interactive_console`) so an autonomous agent cannot self-authorize without owner consent. However, when `TTY_REQUIRED` is raised, printing the exact one-line owner command (`provider-setup.cmd authorize --project "..." --provider antigravity-cli --yes --json`) in the error detail would make human handoff frictionless.
