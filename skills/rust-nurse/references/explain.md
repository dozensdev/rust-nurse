# Explaining and configuring rust-nurse rules

Explain `rust-nurse` rules and edit `rust-nurse.toml` safely. Use this when a user wants to understand a rule or change which rules run — not for fixing diagnostics.

## Workflow

1. Identify the rule ID from the diagnostic (e.g. `rust-nurse/no-unwrap-in-prod` or `no-unwrap-in-prod`).
2. Explain why it matters before changing anything:

```bash
rust-nurse rules explain no-unwrap-in-prod
```

3. Pick the narrowest control matching the user's intent (see decision guide).
4. Apply the change via `rust-nurse rules` (or inline comment) and validate with `rust-nurse --no-tui`.

## Commands

```bash
rust-nurse rules list                              # list all rules + enabled/gated status
rust-nurse rules list --category Async             # filter by category
rust-nurse rules explain <rule>                    # Impact, Why it matters, How to fix
rust-nurse rules disable <rule>                    # set rule = "off" in rust-nurse.toml
rust-nurse rules enable <rule>                     # restore default severity
rust-nurse rules set <rule> warn                   # off | warn | error
```

## Decision guide

- **One specific false positive on a single line** -> add an inline comment immediately above the line:
  ```rust
  // rust-nurse-disable-next-line no-unwrap-in-prod
  let val = parsed.unwrap();
  ```
- **User disagrees with one rule across the whole project** -> `rust-nurse rules disable <rule>`.
- **Rule is useful but too strict or too lenient** -> `rust-nurse rules set <rule> warn` (or `error`).
- **Ignore generated files or specific paths** -> add glob patterns under `[ignore]` in `rust-nurse.toml`:
  ```toml
  [ignore]
  files = ["**/generated/**", "**/target/**"]
  ```
- **Ignore a rule only for specific files** -> use `[[ignore.overrides]]` in `rust-nurse.toml`:
  ```toml
  [[ignore.overrides]]
  files = ["crates/cli/src/**"]
  rules = ["no-unwrap-in-prod"]
  ```
