---
name: rust-nurse
description: Use when finishing a Rust feature, fixing a bug, before committing Rust code, or when the user asks to scan, triage, or clean up Rust diagnostics with rust-nurse. Covers security, unsafe, async, correctness, performance, architecture, and Cargo health.
version: "0.2.0"
---

# rust-nurse

Scans Rust crates and workspaces for security, unsafe, async, correctness, performance, architecture, and Cargo issues. Outputs a 0–100 health score.

## After making Rust code changes

Run `rust-nurse --no-tui --scope changed` and verify the score did not regress.

If the score dropped or new errors appeared, fix the regressions before committing.

## For general cleanup or full triage

Run `rust-nurse --no-tui` (or `rust-nurse --no-tui --clippy` for full type-checked Clippy lints):

1. **Scan**: Run `rust-nurse --no-tui` (or `--json` for structured output).
2. **Prioritize**: Fix `error` / `P0`–`P1` diagnostics first (Security, Unsafe, Async blocking, lock guard drops), then `warning` / `P2`–`P3` items.
3. **Auto-fix**: Run `rust-nurse --fix` for safe mechanical fixes (`no-dbg-macro`, `no-vec-collect-len`).
4. **Edit working tree directly**: Never auto-commit or open PRs unless asked.
5. **Validate**: Run `cargo test --workspace` and re-run `rust-nurse --no-tui` to confirm diagnostics cleared and score improved.

## Configuring or explaining rules

When the user wants to understand a rule, disagrees with one, or wants to disable or tune severity (not fix code), read [references/explain.md](references/explain.md) and follow it. Start with `rust-nurse rules explain <rule>`, then apply the narrowest control via `rust-nurse rules disable|enable|set`.

## Commands & Flags

| Flag / Command | Purpose |
| --- | --- |
| `rust-nurse` | Interactive TUI inspector |
| `rust-nurse --no-tui` | Headless report with Impact / Why / Code Frame / Fix |
| `rust-nurse --clippy` | Include `cargo clippy` diagnostics |
| `rust-nurse --scope changed --base main` | Report issues in files changed vs `main` |
| `rust-nurse --scope lines --base main` | Report issues only on changed diff lines |
| `rust-nurse --project <crate>` | Scope scan to specific workspace crate(s) |
| `rust-nurse --baseline report.json` | Report only new findings vs a saved `--json` report |
| `rust-nurse --sarif` / `--json` | Machine-readable SARIF v2.1.0 or JsonReportV3 output |
| `rust-nurse --agent-prompt` | Output prioritized markdown fix prompt for agents |
| `rust-nurse --score-only` | Output only the numeric score (0–100) |
| `rust-nurse --no-tui --compact` | One-line-per-diagnostic compact output |
| `rust-nurse -c <dir>` | Run the scan in a specific working directory |
| `rust-nurse --warning-exit-code 123` | Return custom exit code for non-blocking warnings in CI |
| `rust-nurse why <file:line>` | Explain diagnostics and suppression at a single line |

Output modes (`--json`, `--sarif`, `--compact`, `--score-only`, `--agent-prompt`) are
mutually exclusive — combining them exits with code `2` and a clear error. Use one.
