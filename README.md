<p align="center">
  <img src="./assets/banner.png" alt="rust-nurse" width="100%">
</p>

**rust-nurse** runs deterministic health checks on Rust crates and workspaces. It reports issues across security, `unsafe` invariants, async/concurrency, correctness, performance, Cargo manifests, and module architecture, and computes a `0-100` local health score.

---

## Install

```bash
# Run without installing globally (downloads prebuilt release binary)
npx rust-nurse@latest

# Or install from source with Cargo
cargo install --path crates/cli
```

## Quick Start

### 1. Run a scan

Run from your project or workspace root:

```bash
# Interactive TUI inspector (default in TTY)
rust-nurse

# Headless terminal report with Impact / Why / Code Frame / Fix
rust-nurse --no-tui

# Include type-checked cargo clippy diagnostics
rust-nurse --clippy
```

### 2. Install for agents

Install the `rust-nurse` skill and pre-commit hook for Claude Code, Cursor, Codex, and OpenCode:

```bash
rust-nurse install
```

In the interactive TUI, press `Tab` -> `Copy prompt for agent` (or `p`) to copy a context-bounded Top-10 fix prompt. Full diagnostics are written to `.rust-nurse-cache/handoff/` for on-demand inspection.

### 3. Run in CI

Generate a GitHub Actions workflow that scans pull requests:

```bash
rust-nurse ci install
```

Or upload SARIF directly to GitHub Code Scanning:

```yaml
- name: Run rust-nurse
  run: rust-nurse --scope changed --base ${{ github.base_ref || 'main' }} --sarif > rust-nurse.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: rust-nurse.sarif
```

### 4. Configure rules

Generate a starter `rust-nurse.toml`:

```bash
rust-nurse init
```

Or manage rules from the CLI:

```bash
rust-nurse rules list
rust-nurse rules explain no-blocking-in-async
rust-nurse rules enable no-unwrap-in-prod
rust-nurse rules disable no-lossy-as-cast
rust-nurse rules set no-unwrap-in-prod error
```

Example `rust-nurse.toml`:

```toml
warnings = true
clippy = false
respectInlineDisables = true
maxFunctionLines = 100
maxFunctionArgs = 7
maxNestingDepth = 5

[rules]
"no-lossy-as-cast" = "off"
"no-unwrap-in-prod" = "error"

[ignore]
rules = []
files = ["**/generated/**", "**/target/**"]
```

Suppress a single line inline:

```rust
// rust-nurse-disable-next-line no-unwrap-in-prod
let value = parsed.unwrap();
```

---

## What It Checks

| Category | Examples |
| --- | --- |
| **Security** | Hardcoded secrets/JWT/DB URIs (`.rs`, `.env*`, `.toml`, `.yaml`, `.json`, `.pem`), SQL `format!` injection, shell command injection, path traversal, SSRF, disabled TLS verification, permissive CORS, unbounded HTTP body limits, weak hashes (`MD5`/`SHA-1`), predictable `temp_dir()` paths |
| **Unsafe** | `static mut`, `env::set_var`/`remove_var`, `mem::zeroed`, `mem::transmute`, `MaybeUninit::assume_init`, missing or trivial `// SAFETY:` comments on `unsafe` blocks/fns/impls |
| **Async** | Blocking I/O (`std::fs::*`, `thread::sleep`, `Command::output`, `TcpStream::connect`, `io::stdin`) in `async fn`, `reqwest::blocking` in async code, `std::sync::Mutex` in async, `Rc` in async, unbounded channels, discarded `tokio::spawn` handles, dropped futures |
| **Correctness** | Dropped lock guards (`let _ = mutex.lock()`), `.unwrap()`/`.expect()` in prod, `todo!()`/`unimplemented!()`, `panic!()`/`assert!()`/`process::exit()` in libraries, silent `Err(_) => {}`, float `==`/`!=`, integer division by zero |
| **Performance** | `.clone()` in loops, `Regex::new` in loops, `.collect::<Vec<_>>().len()`, `push_str(&format!(...))`, eager `format!()` in logs, `Box::leak`, `.chars().count() == 0` |
| **Architecture** | `pub use *` wildcard re-exports, missing `Debug` on public types, missing `rust-version` (MSRV) or `license`, path deps without `version`, circular module imports, missing `Cargo.lock` |
| **Maintainability** | Duplicate function bodies, orphan `.rs` files under `src/`, unused `Cargo.toml` dependencies, unused `pub` items in binaries, large functions, deep nesting, `#![allow(warnings)]` |

---

## CLI Reference

| Command / Flag | Description |
| --- | --- |
| `rust-nurse [PATH...]` | Scan directory or specific `.rs` files |
| `-c, --cwd <DIR>` | Working directory to run the scan in |
| `--scope full \| changed \| lines` | Scan whole workspace, changed files, or changed diff lines only (default: `full`) |
| `--base <BRANCH>` | Base branch for `--scope changed` / `lines` (default: `main`, falls back to `master`/`origin/main`) |
| `--staged` | Scan git-staged `.rs` files (for pre-commit hooks) |
| `--project <CRATE,...>` | Filter workspace scan to specific crate names or paths |
| `--clippy` | Run `cargo clippy` and merge type-checked diagnostics |
| `--fix` | Apply safe mechanical fixes (`no-dbg-macro`, `no-vec-collect-len`) |
| `--json` / `--sarif` | Emit `JsonReportV3` or SARIF v2.1.0 JSON |
| `--compact` | Compact one-line-per-diagnostic terminal output |
| `--baseline <FILE>` | Compare against a saved `--json` report and report only new issues |
| `--output-dir <DIR>` | Write `report.json` and `rust-nurse.sarif` artifacts (combinable with any mode) |
| `--agent-prompt` | Print a context-bounded Top-10 fix prompt for AI coding agents |
| `--score-only` | Print the numeric score only (deprecated alias: `--score`) |
| `--no-score` | Skip health score calculation |
| `--color` / `--no-color` | Force or disable colored output (honors `NO_COLOR`) |
| `--blocking error \| warning \| none` | Configure CI failure threshold (default: `error`) |
| `--warning-exit-code <N>` | Custom exit code (`2-255`) when non-blocking warnings exist |
| `rust-nurse why <file:line>` | Explain diagnostics and inline suppression at a specific line |

Output modes are mutually exclusive: pick exactly one of `--json`, `--sarif`, `--compact`,
`--score-only`, or `--agent-prompt`; combining them exits with code `2` and a clear error.

### Interactive TUI Controls

- `Up` / `Down` or `j` / `k`: Move between diagnostics and actions
- `Left` / `Right` or `h` / `l`: Cycle occurrences of the selected rule
- `Tab`: Jump to action menu (`Copy prompt for agent`, `Add to GitHub Actions`, `Quit`)
- `p`: Copy prioritized agent prompt to clipboard
- `Enter`: Run selected action
- `q` / `Esc`: Quit

---

## License

[MIT](LICENSE)
