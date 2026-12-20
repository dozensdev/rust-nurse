mod agent_install;
mod agent_prompt;
mod reporter;
mod tui;

use agent_install::install_agent_skills_and_hook;
use agent_prompt::build_agent_prompt;
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::Colorize;
use reporter::{print_code_frame_with_caret, print_terminal_report, resolve_exit_code};
use rust_nurse_analyzers::{ScanOptions, run_all_analyzers};
use rust_nurse_core::brand::{
    APP_NAME, CACHE_DIR_NAME, DEFAULT_SARIF_FILENAME, DEFAULT_WORKFLOW_FILENAME,
    INLINE_DISABLE_NEXT_LINE, PRIMARY_CONFIG_FILENAME,
};
use rust_nurse_core::cache::{WholeScanCache, hash_bytes};
use rust_nurse_core::git::{
    get_changed_line_ranges, get_changed_rust_files, get_git_info, get_staged_rust_files,
    get_worktree_fingerprint,
};
use rust_nurse_core::{
    BlockingLevel, Category, DiagnosticPipeline, JsonReportDiffInfo, JsonReportMode, JsonReportV3,
    LocalScoreEngine, RuleSeveritySetting, ScoreEngine, Severity, build_json_report,
    build_sarif_report, discover_project, filter_new_against_baseline, list_rust_source_files,
    load_config, normalize_path, update_category_config, update_rule_severity_config,
};
use rust_nurse_rules::{RULE_REGISTRY, apply_safe_fixes, find_rule, should_enable_rule};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

const EXAMPLES_EPILOG: &str = "\
Examples:
  rust-nurse                                        scan the current project (TUI in a terminal)
  rust-nurse --no-tui                               headless report with Impact / Why / Code Frame / Fix
  rust-nurse --no-tui --compact                     one line per diagnostic
  rust-nurse --no-tui --clippy                      include type-checked cargo clippy diagnostics
  rust-nurse --scope changed --base main            only new issues vs main
  rust-nurse --staged                               scan staged files (pre-commit hook)
  rust-nurse --project crates/core,crates/cli       scan specific crates only
  rust-nurse --json > report.json                   machine-readable JsonReportV3 report
  rust-nurse --sarif > rust-nurse.sarif             SARIF v2.1.0 for GitHub Code Scanning
  rust-nurse --json --baseline report.json          report only new issues vs a saved report
  rust-nurse --score-only                           print only the numeric health score (0-100)
  rust-nurse --fix                                  apply safe mechanical fixes
  rust-nurse why src/lib.rs:42                      explain why a rule fired at a line

Output modes:
  Exactly one of --json, --sarif, --compact, --score-only, --agent-prompt may be used;
  combining them is an error. --output-dir writes artifacts alongside any mode.

Configuration:
  Add a rust-nurse.toml in the project root (run `rust-nurse init` to create one).
  Manage rules with `rust-nurse rules list|explain|enable|disable|set`.
  CLI flags override rust-nurse.toml values.
";

#[derive(Parser)]
#[command(
    name = APP_NAME,
    version,
    about = "Scan Rust projects for security, async, performance, correctness, and maintainability issues",
    after_help = EXAMPLES_EPILOG,
    after_long_help = EXAMPLES_EPILOG,
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Directory or .rs files to scan (defaults to current directory)
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Working directory to run the scan in (config, git, and paths resolve from here)
    #[arg(short = 'c', long, value_name = "DIR")]
    cwd: Option<PathBuf>,

    /// Scan scope: full project, changed files, or changed lines only (default: full)
    #[arg(long, value_enum, default_value_t = ScopeArg::Full)]
    scope: ScopeArg,

    /// Base branch for --scope changed/lines (default: main; falls back to master/origin/main)
    #[arg(long, default_value = "main")]
    base: String,

    /// Filter workspace scan to specific crate names or paths (comma-separated)
    #[arg(long, value_delimiter = ',')]
    project: Vec<String>,

    /// With --scope changed, exclude untracked .rs files (they are scanned by default)
    #[arg(long)]
    no_untracked: bool,

    /// Apply safe, semantics-preserving auto-fixes (no-dbg-macro, no-vec-collect-len)
    #[arg(long)]
    fix: bool,

    /// Print a prioritized fix prompt for AI coding agents and exit
    #[arg(long)]
    agent_prompt: bool,

    /// Disable the interactive TUI and print the report to stdout (TUI is the default in terminals)
    #[arg(long)]
    no_tui: bool,

    /// Compact one-line-per-diagnostic output (terminal format; mutually exclusive with other output modes)
    #[arg(long)]
    compact: bool,

    /// Scan only git-staged .rs files (pre-commit hook mode)
    #[arg(long)]
    staged: bool,

    /// Output machine-readable JsonReportV3 JSON
    #[arg(long)]
    json: bool,

    /// Output SARIF v2.1.0 JSON (for GitHub Code Scanning / SAST)
    #[arg(long)]
    sarif: bool,

    /// With --json, write the report to this file instead of stdout
    #[arg(long, value_name = "PATH")]
    json_out: Option<PathBuf>,

    /// With --json, emit compact JSON (no indentation)
    #[arg(long)]
    json_compact: bool,

    /// Compare against a previous JsonReportV3 baseline and report only new issues
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Write report.json and rust-nurse.sarif artifacts to a directory
    #[arg(long, value_name = "DIR")]
    output_dir: Option<PathBuf>,

    /// Print only the numeric health score (0-100)
    #[arg(long)]
    score_only: bool,

    /// Deprecated alias for --score-only
    #[arg(long = "score", hide = true)]
    score_legacy: bool,

    /// Skip health score calculation
    #[arg(long)]
    no_score: bool,

    /// Hide warning-level diagnostics (warnings are shown by default)
    #[arg(long)]
    no_warnings: bool,

    /// Disable the per-file lint cache (caching is on by default)
    #[arg(long)]
    no_cache: bool,

    /// Audit mode: ignore inline `// rust-nurse-disable-*` comments (they are honored by default)
    #[arg(long)]
    no_respect_inline_disables: bool,

    /// Also run `cargo clippy` and merge diagnostics
    #[arg(long)]
    clippy: bool,

    /// Skip network-dependent checks (e.g. cargo-audit)
    #[arg(long)]
    offline: bool,

    /// Filter output to a single diagnostic category
    #[arg(long)]
    category: Option<String>,

    /// Minimum severity that causes a non-zero exit code (default: error)
    #[arg(long, value_enum, default_value_t = BlockingArg::Error)]
    blocking: BlockingArg,

    /// Optional exit code (2-255) when non-blocking warnings are present
    #[arg(long)]
    warning_exit_code: Option<u8>,

    /// Force colored output
    #[arg(long)]
    color: bool,

    /// Disable colored output (also honors NO_COLOR)
    #[arg(long)]
    no_color: bool,
}

impl Cli {
    fn is_score_only(&self) -> bool {
        self.score_only || self.score_legacy
    }

    /// Modes whose stdout is machine-consumed (no human-facing summaries).
    fn is_structured_output(&self) -> bool {
        self.json || self.sarif || self.is_score_only() || self.agent_prompt
    }

    /// Exactly one output mode may be selected.
    fn validate_output_modes(&self) -> Result<(), String> {
        let mut modes: Vec<&str> = Vec::new();
        if self.json {
            modes.push("--json");
        }
        if self.sarif {
            modes.push("--sarif");
        }
        if self.compact {
            modes.push("--compact");
        }
        if self.is_score_only() {
            modes.push("--score-only");
        }
        if self.agent_prompt {
            modes.push("--agent-prompt");
        }
        if modes.len() > 1 {
            return Err(format!(
                "conflicting output modes: {}. Choose exactly one of --json, --sarif, --compact, --score-only, --agent-prompt.",
                modes.join(", ")
            ));
        }
        if self.is_score_only() && self.no_score {
            return Err(
                "--score-only conflicts with --no-score (there would be no score to print)."
                    .to_string(),
            );
        }
        if (self.json_out.is_some() || self.json_compact) && !self.json {
            return Err(
                "--json-out / --json-compact require --json (they only change how the JSON report is emitted)."
                    .to_string(),
            );
        }
        if self.color && self.no_color {
            return Err("--color conflicts with --no-color.".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    Full,
    Changed,
    Lines,
}

#[derive(Clone, Copy, ValueEnum)]
enum BlockingArg {
    Error,
    Warning,
    None,
}

impl From<BlockingArg> for BlockingLevel {
    fn from(value: BlockingArg) -> Self {
        match value {
            BlockingArg::Error => BlockingLevel::Error,
            BlockingArg::Warning => BlockingLevel::Warning,
            BlockingArg::None => BlockingLevel::None,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Explain why a rule fired at <file:line>
    Why {
        /// Target location in the form path/to/file.rs:LINE
        target: String,
    },
    /// List or explain available rules and their status in the current project
    Rules(RulesArgs),
    /// Create a starter rust-nurse.toml configuration file
    Init,
    /// Manage CI integration
    Ci {
        #[command(subcommand)]
        action: CiAction,
    },
    /// Install AI coding agent skills (Claude Code, Cursor, Codex, OpenCode) and git pre-commit hook
    Install {
        /// Preview files without writing
        #[arg(long)]
        dry_run: bool,
        /// Skip installing .git/hooks/pre-commit
        #[arg(long)]
        no_hook: bool,
    },
}

#[derive(Args)]
struct RulesArgs {
    #[command(subcommand)]
    action: Option<RulesAction>,

    /// Filter by category (Security, Async, Performance, Correctness, Unsafe, Maintainability, Architecture)
    #[arg(long)]
    category: Option<String>,

    /// Output rules as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum RulesAction {
    /// List all rules (default)
    List {
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        json: bool,
        /// Only show rules your rust-nurse.toml has changed from the default
        #[arg(long)]
        configured: bool,
    },
    /// Explain why a rule matters and how to configure it
    Explain {
        /// Rule ID (e.g. no-unwrap-in-prod or rust-nurse/no-unwrap-in-prod)
        rule: String,
        #[arg(long)]
        json: bool,
    },
    /// Disable a rule in rust-nurse.toml
    Disable { rule: String },
    /// Enable a rule (clears any off override or sets warn/error)
    Enable {
        rule: String,
        #[arg(long)]
        severity: Option<String>,
    },
    /// Set a rule's severity in rust-nurse.toml (off | warn | error)
    Set { rule: String, severity: String },
    /// Set a whole category's severity in rust-nurse.toml (off | warn | error)
    Category { category: String, severity: String },
}

#[derive(Subcommand)]
enum CiAction {
    /// Write .github/workflows/rust-nurse.yml
    Install,
    /// Render a pull-request comment from a JSON report (used by CI; prints markdown)
    Comment {
        /// Path to a `--json` report (reads stdin when omitted)
        #[arg(long, value_name = "FILE")]
        report: Option<PathBuf>,
    },
}

/// Flags removed from the CLI, each mapped to migration guidance. Detected in
/// raw argv so an upgrading user gets an actionable error instead of clap's
/// generic "unexpected argument".
const REMOVED_FLAGS: &[(&str, &str)] = &[
    (
        "--verbose",
        "the rich Impact / Why / Code Frame / Fix report is now the default; there is nothing to enable",
    ),
    (
        "-v",
        "the rich Impact / Why / Code Frame / Fix report is now the default; there is nothing to enable",
    ),
];

fn check_removed_flags() -> bool {
    for arg in std::env::args().skip(1) {
        if arg == "--" {
            break;
        }
        let name = arg.split('=').next().unwrap_or(&arg);
        if let Some((flag, guidance)) = REMOVED_FLAGS.iter().find(|(f, _)| *f == name) {
            eprintln!(
                "{} `{}` was removed — {}",
                "error:".red().bold(),
                flag,
                guidance
            );
            return true;
        }
    }
    false
}

fn apply_color_preference(cli: &Cli) {
    if cli.no_color {
        colored::control::set_override(false);
    } else if cli.color {
        colored::control::set_override(true);
    } else if std::env::var_os("NO_COLOR").is_some() {
        colored::control::set_override(false);
    }
}

fn main() {
    if check_removed_flags() {
        process::exit(2);
    }
    let cli = Cli::parse();
    apply_color_preference(&cli);
    if let Some(dir) = &cli.cwd {
        if let Err(e) = std::env::set_current_dir(dir) {
            eprintln!(
                "{} cannot change working directory to {}: {e}",
                "error:".red().bold(),
                dir.display()
            );
            process::exit(1);
        }
    }
    let exit_code = match &cli.command {
        Some(Commands::Why { target }) => run_why(target),
        Some(Commands::Rules(args)) => match &args.action {
            Some(RulesAction::Explain { rule, json }) => run_rules_explain(rule, *json),
            Some(RulesAction::Disable { rule }) => run_rules_set(rule, "off"),
            Some(RulesAction::Enable { rule, severity }) => {
                run_rules_enable(rule, severity.as_deref())
            }
            Some(RulesAction::Set { rule, severity }) => run_rules_set(rule, severity),
            Some(RulesAction::Category { category, severity }) => {
                run_rules_category(category, severity)
            }
            Some(RulesAction::List {
                category,
                json,
                configured,
            }) => run_rules(category.as_deref(), *json, *configured),
            None => run_rules(args.category.as_deref(), args.json, false),
        },
        Some(Commands::Init) => run_init(),
        Some(Commands::Ci {
            action: CiAction::Install,
        }) => run_ci_install(),
        Some(Commands::Ci {
            action: CiAction::Comment { report },
        }) => run_ci_comment(report.as_deref()),
        Some(Commands::Install { dry_run, no_hook }) => {
            install_agent_skills_and_hook(*dry_run, *no_hook)
        }
        None => run_scan(&cli),
    };
    process::exit(exit_code);
}

fn run_scan(cli: &Cli) -> i32 {
    let start = Instant::now();
    if let Err(e) = cli.validate_output_modes() {
        eprintln!("{} {e}", "error:".red().bold());
        return 2;
    }
    // A missing path must be a loud usage error, not a silent empty report:
    // in CI an invalid path would otherwise "pass" with zero issues.
    for p in &cli.paths {
        if !p.exists() {
            eprintln!(
                "{} scan path does not exist: {}",
                "error:".red().bold(),
                p.display()
            );
            return 2;
        }
    }
    let explicit_file_selection = cli.paths.iter().any(|p| p.is_file());
    if let Some(out_dir) = &cli.output_dir {
        if out_dir.is_file() {
            eprintln!(
                "{} --output-dir points at a file, not a directory: {}",
                "error:".red().bold(),
                out_dir.display()
            );
            return 2;
        }
    }
    if let Some(baseline_path) = &cli.baseline {
        if !baseline_path.is_file() {
            eprintln!(
                "{} baseline file does not exist: {} (generate one with `--json > report.json`)",
                "error:".red().bold(),
                baseline_path.display()
            );
            return 2;
        }
    }
    if cli.score_legacy {
        eprintln!("note: --score is a deprecated alias for --score-only; update your command.");
    }
    let target_dir = resolve_target_dir(&cli.paths);

    let mut project = match discover_project(&target_dir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{} {e}", "error:".red().bold());
            return 1;
        }
    };

    let loaded_config = match load_config(&project.root_dir, &project.workspace_root) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} {e}", "error:".red().bold());
            return 1;
        }
    };
    let config = loaded_config.config;

    let effective_base =
        rust_nurse_core::git::resolve_effective_base(&project.workspace_root, &cli.base);
    let (mut files, mode, diff_info) =
        match select_scan_files(cli, &project.root_dir, &effective_base) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("{} {e}", "error:".red().bold());
                return 1;
            }
        };

    // Workspace-relative scope roots for the run: scanning a subdirectory or
    // using --project must keep workspace-level passes (env secrets, supply
    // chain, clippy) from reporting files the user did not ask about.
    let rel_of = |p: &PathBuf| -> Option<String> {
        p.strip_prefix(&project.workspace_root)
            .ok()
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .filter(|s| !s.is_empty())
    };
    let mut scope_roots: Vec<String> = Vec::new();

    if !cli.project.is_empty() {
        let selected_roots: Vec<PathBuf> = project
            .crates
            .iter()
            .filter(|c| {
                cli.project.iter().any(|sel| {
                    c.name == *sel
                        || c.root_dir
                            .strip_prefix(&project.workspace_root)
                            .ok()
                            .is_some_and(|rel| rel.to_string_lossy().replace('\\', "/") == *sel)
                })
            })
            .map(|c| c.root_dir.clone())
            .collect();

        scope_roots.extend(selected_roots.iter().filter_map(&rel_of));

        if selected_roots.is_empty() {
            eprintln!(
                "{} No matching workspace crates for --project {:?}",
                "error:".red().bold(),
                cli.project
            );
            return 1;
        }
        files.retain(|f| selected_roots.iter().any(|root| f.starts_with(root)));
    } else if !explicit_file_selection && project.root_dir != project.workspace_root {
        // A directory target inside the workspace (e.g. one crate of a
        // workspace): scope workspace-level passes to it as well.
        if let Some(rel) = rel_of(&project.root_dir) {
            scope_roots.push(rel);
        }
    }

    let run_clippy = cli.clippy || config.clippy.unwrap_or(false);
    let is_diff_mode = matches!(mode, JsonReportMode::Diff | JsonReportMode::Staged);
    // For scoped runs the project-wide source count would overstate the
    // scanned surface; the selected file list is the accurate one. Computed
    // before `files` is moved into the analyzer options.
    if !scope_roots.is_empty() && matches!(mode, JsonReportMode::Full) {
        project.source_file_count = files.len();
    }
    // Whole-scan cache is safe for explicit paths too because the cache key
    // includes the exact file list, so any different scan gets its own key.
    let can_use_whole_cache = !cli.no_cache
        && !cli.fix
        && cli.project.is_empty()
        && matches!(mode, JsonReportMode::Full)
        && project.root_dir == project.workspace_root
        && !files.is_empty();

    let whole_cache_key = if can_use_whole_cache {
        get_worktree_fingerprint(&project.workspace_root).map(|wt| {
            let cfg_str = serde_json::to_string(&config).unwrap_or_default();
            let mut sorted_files: Vec<&PathBuf> = files.iter().collect();
            sorted_files.sort();
            let files_str = sorted_files
                .iter()
                .map(|p| p.to_string_lossy())
                .collect::<Vec<_>>()
                .join("\n");
            hash_bytes(
                format!(
                    "{}|{}|{}|{}|{}|{}|{}",
                    env!("CARGO_PKG_VERSION"),
                    project.root_dir.to_string_lossy(),
                    wt,
                    cfg_str,
                    run_clippy,
                    cli.offline,
                    files_str
                )
                .as_bytes(),
            )
        })
    } else {
        None
    };

    let raw_diagnostics = if let Some(ref key) = whole_cache_key {
        if let Some(cached) = WholeScanCache::load_matching(&project.workspace_root, key) {
            cached
        } else {
            let fresh = run_all_analyzers(
                &project,
                &config,
                &ScanOptions {
                    files,
                    run_clippy,
                    offline: cli.offline,
                    use_cache: !cli.no_cache,
                    is_diff_mode,
                    explicit_file_selection,
                    scope_roots: scope_roots.clone(),
                },
            );
            WholeScanCache::save(&project.workspace_root, key.clone(), &fresh);
            fresh
        }
    } else {
        run_all_analyzers(
            &project,
            &config,
            &ScanOptions {
                files,
                run_clippy,
                offline: cli.offline,
                use_cache: !cli.no_cache,
                is_diff_mode,
                explicit_file_selection,
                scope_roots: scope_roots.clone(),
            },
        )
    };

    let show_warnings = if cli.no_warnings {
        false
    } else {
        config.warnings.unwrap_or(true)
    };
    let respect_inline = if cli.no_respect_inline_disables {
        false
    } else {
        config.respect_inline_disables.unwrap_or(true)
    };

    let mut pipeline = DiagnosticPipeline::new(
        &project.workspace_root,
        config,
        show_warnings,
        respect_inline,
    );
    let mut diagnostics = pipeline.process(raw_diagnostics);

    if matches!(cli.scope, ScopeArg::Lines) {
        match get_changed_line_ranges(&project.workspace_root, &effective_base) {
            Ok(line_ranges) => {
                diagnostics.retain(|d| {
                    let norm = d.file_path.replace('\\', "/");
                    line_ranges.get(&norm).is_some_and(|ranges| {
                        ranges
                            .iter()
                            .any(|&(start, end)| d.line >= start && d.line <= end)
                    })
                });
            }
            Err(e) => {
                eprintln!(
                    "{} Failed to read git diff hunks: {e}",
                    "error:".red().bold()
                );
                return 1;
            }
        }
    }

    if cli.fix {
        let fix_summary = apply_safe_fixes(&project.workspace_root, &diagnostics);
        if fix_summary.fixes_applied > 0 && !cli.is_structured_output() {
            eprintln!(
                "{} Applied {} safe fix(es) across {} file(s).",
                "✔".green().bold(),
                fix_summary.fixes_applied,
                fix_summary.files_modified
            );
        }
    }

    if let Some(cat_str) = &cli.category {
        if let Some(cat) = Category::from_str_insensitive(cat_str) {
            diagnostics.retain(|d| d.category == cat);
        } else {
            eprintln!("{} Unknown category '{cat_str}'", "error:".red().bold());
            return 1;
        }
    }

    let mut effective_mode = mode;
    if let Some(baseline_path) = &cli.baseline {
        match fs::read_to_string(baseline_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<JsonReportV3>(&raw).ok())
        {
            Some(baseline_report) => {
                let (new_diags, hidden_count) =
                    filter_new_against_baseline(diagnostics, &baseline_report);
                diagnostics = new_diags;
                effective_mode = JsonReportMode::Baseline;
                if !cli.is_structured_output() && hidden_count > 0 {
                    eprintln!(
                        "{} Filtered {hidden_count} baseline diagnostic(s); showing new issues only.",
                        "info:".cyan().bold()
                    );
                }
            }
            None => {
                eprintln!(
                    "{} Failed to read baseline report from {}",
                    "error:".red().bold(),
                    baseline_path.display()
                );
                return 1;
            }
        }
    }

    let score = if cli.no_score {
        None
    } else {
        Some(LocalScoreEngine.compute(&diagnostics, project.source_file_count))
    };

    if let Some(out_dir) = &cli.output_dir {
        if let Err(e) = fs::create_dir_all(out_dir) {
            eprintln!("Failed to create output directory: {e}");
            return 1;
        }
        let report = build_json_report(
            env!("CARGO_PKG_VERSION"),
            effective_mode,
            &project,
            &diagnostics,
            score.as_ref(),
            diff_info.clone(),
            pipeline.summarize_suppressions(),
        );
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = fs::write(out_dir.join("report.json"), json);
        }
        let sarif = build_sarif_report(env!("CARGO_PKG_VERSION"), &diagnostics);
        if let Ok(sarif_json) = serde_json::to_string_pretty(&sarif) {
            let _ = fs::write(out_dir.join(DEFAULT_SARIF_FILENAME), sarif_json);
        }
    }

    if cli.is_score_only() {
        if let Some(s) = &score {
            println!("{}", s.score);
        }
        return resolve_exit_code(&diagnostics, cli.blocking.into(), cli.warning_exit_code);
    }

    if cli.agent_prompt {
        print!(
            "{}",
            build_agent_prompt(&project, &diagnostics, score.as_ref())
        );
        return resolve_exit_code(&diagnostics, cli.blocking.into(), cli.warning_exit_code);
    }

    if cli.sarif {
        let sarif = build_sarif_report(env!("CARGO_PKG_VERSION"), &diagnostics);
        match serde_json::to_string_pretty(&sarif) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("Failed to serialize SARIF report: {e}");
                return 1;
            }
        }
    } else if cli.json {
        let report = build_json_report(
            env!("CARGO_PKG_VERSION"),
            effective_mode,
            &project,
            &diagnostics,
            score.as_ref(),
            diff_info,
            pipeline.summarize_suppressions(),
        );
        let serialized = if cli.json_compact {
            serde_json::to_string(&report)
        } else {
            serde_json::to_string_pretty(&report)
        };
        match serialized {
            Ok(json) => {
                if let Some(out_path) = &cli.json_out {
                    if let Err(e) = fs::write(out_path, &json) {
                        eprintln!("Failed to write JSON report to {}: {e}", out_path.display());
                        return 1;
                    }
                } else {
                    println!("{json}");
                }
            }
            Err(e) => {
                eprintln!("Failed to serialize JSON report: {e}");
                return 1;
            }
        }
    } else if std::io::stdout().is_terminal() && !cli.no_tui && !cli.compact {
        if let Some(s) = &score {
            if let Err(e) = tui::run_tui(&project, &diagnostics, s) {
                eprintln!("TUI error ({e}), falling back to terminal output.");
                print_terminal_report(
                    &project,
                    &diagnostics,
                    score.as_ref(),
                    &pipeline.summarize_suppressions(),
                    start.elapsed().as_millis(),
                    cli.compact,
                );
            }
        } else {
            print_terminal_report(
                &project,
                &diagnostics,
                score.as_ref(),
                &pipeline.summarize_suppressions(),
                start.elapsed().as_millis(),
                cli.compact,
            );
        }
    } else {
        print_terminal_report(
            &project,
            &diagnostics,
            score.as_ref(),
            &pipeline.summarize_suppressions(),
            start.elapsed().as_millis(),
            cli.compact,
        );
        if !cli.offline && !is_diff_mode {
            let missing = rust_nurse_analyzers::supply_chain::missing_supply_chain_tools(
                &project,
                cli.offline,
            );
            if !missing.is_empty() {
                eprintln!(
                    "{}",
                    format!(
                        "note: {} not installed; skipping external supply-chain advisory scan (pass --offline to silence)",
                        missing.join(", ")
                    )
                    .dimmed()
                );
            }
        }
    }

    resolve_exit_code(&diagnostics, cli.blocking.into(), cli.warning_exit_code)
}

fn select_scan_files(
    cli: &Cli,
    root_dir: &Path,
    effective_base: &str,
) -> rust_nurse_core::Result<(Vec<PathBuf>, JsonReportMode, Option<JsonReportDiffInfo>)> {
    if cli.staged {
        let staged = get_staged_rust_files(root_dir)?;
        let files: Vec<PathBuf> = staged.into_iter().collect();
        return Ok((files, JsonReportMode::Staged, None));
    }

    if matches!(cli.scope, ScopeArg::Changed | ScopeArg::Lines) {
        let changed = get_changed_rust_files(root_dir, effective_base, !cli.no_untracked)?;
        let git_info = get_git_info(root_dir);
        let diff_info = JsonReportDiffInfo {
            base_branch: effective_base.to_string(),
            current_branch: git_info.and_then(|g| g.current_branch),
            changed_file_count: changed.len(),
        };
        let files: Vec<PathBuf> = changed.into_iter().collect();
        return Ok((files, JsonReportMode::Diff, Some(diff_info)));
    }

    let explicit_rs_files: Vec<PathBuf> = cli
        .paths
        .iter()
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .map(|p| normalize_path(fs::canonicalize(p).unwrap_or_else(|_| p.clone())))
        .collect();

    if !explicit_rs_files.is_empty() {
        return Ok((explicit_rs_files, JsonReportMode::Full, None));
    }

    Ok((list_rust_source_files(root_dir), JsonReportMode::Full, None))
}

fn resolve_target_dir(paths: &[PathBuf]) -> PathBuf {
    if let Some(first) = paths.first() {
        if first.is_file() {
            return first
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
        }
        return first.clone();
    }
    PathBuf::from(".")
}

fn run_why(target: &str) -> i32 {
    let Some((file_part, line_part)) = target.rsplit_once(':') else {
        eprintln!("Usage: rust-nurse why <file.rs:line>");
        return 1;
    };
    let Ok(target_line) = line_part.parse::<usize>() else {
        eprintln!("Invalid line number: {line_part}");
        return 1;
    };
    let file_path = PathBuf::from(file_part);
    if !file_path.is_file() {
        eprintln!("File not found: {file_part}");
        return 1;
    }

    let dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let Ok(project) = discover_project(dir) else {
        eprintln!("Could not discover Cargo project for {file_part}");
        return 1;
    };
    let config = load_config(&project.root_dir, &project.workspace_root)
        .map(|c| c.config)
        .unwrap_or_default();

    let abs_file = normalize_path(fs::canonicalize(&file_path).unwrap_or(file_path));
    // `why` explains one file:line — workspace-wide secret scans are noise here.
    let raw_diags = rust_nurse_rules::scan_files(&project, &config, &[abs_file], false, false);
    let mut pipeline = DiagnosticPipeline::new(
        &project.workspace_root,
        config.clone(),
        config.warnings.unwrap_or(true),
        config.respect_inline_disables.unwrap_or(true),
    );
    let diags = pipeline.process(raw_diags);
    let matching: Vec<_> = diags
        .into_iter()
        .filter(|d| d.line == target_line)
        .collect();

    if matching.is_empty() {
        println!("No {APP_NAME} diagnostics at {file_part}:{target_line}.");
        return 0;
    }

    for d in matching {
        let title = d.title.as_deref().unwrap_or(&d.rule);
        println!(
            "{} — {} ({}, {:?})",
            d.full_rule_id().bold().cyan(),
            title.bold(),
            d.severity.as_str(),
            d.tier
        );
        println!("  {} {}", "Category:".dimmed(), d.category.as_str());
        println!("  {}   {}", "Impact:".cyan(), d.category.impact());
        println!("  {}      {}", "Why:".cyan(), d.message);
        print_code_frame_with_caret(
            &project.workspace_root,
            &d.file_path,
            d.line,
            d.column,
            "  ",
        );
        println!("  {}      {}", "Fix:".cyan(), d.help);
        if let Some(meta) = find_rule(&d.rule) {
            println!("\n  {}", "Why it matters:".bold());
            println!("  {}", meta.recommendation);
        }
        println!(
            "\n  {} // {INLINE_DISABLE_NEXT_LINE} {}",
            "Suppress:".dimmed(),
            d.rule
        );
        println!();
    }
    0
}

fn run_rules_explain(rule_query: &str, as_json: bool) -> i32 {
    let Some(entry) = find_rule(rule_query) else {
        eprintln!("{} Unknown rule '{rule_query}'", "error:".red().bold());
        return 1;
    };

    let project = discover_project(Path::new(".")).ok();
    let status = match &project {
        Some(p) if should_enable_rule(entry, p) => "enabled",
        Some(_) => "gated (capability not present)",
        None => "available",
    };

    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&entry) {
            println!("{json}");
        }
        return 0;
    }

    println!(
        "\n{} — {}",
        format!("{}/{}", entry.plugin, entry.id).bold().cyan(),
        entry.title.bold()
    );
    println!("  {:<18} {}", "Category:".dimmed(), entry.category.as_str());
    println!(
        "  {:<18} {}",
        "Default severity:".dimmed(),
        entry.default_severity.as_str()
    );
    println!("  {:<18} {:?}", "Tier:".dimmed(), entry.tier);
    println!("  {:<18} {}", "Status:".dimmed(), status);
    if !entry.requires.is_empty() {
        println!(
            "  {:<18} {}",
            "Requires:".dimmed(),
            entry.requires.join(", ")
        );
    }

    println!("\n{}", "Impact".bold());
    println!("  {}", entry.category.impact());

    println!("\n{}", "Why it matters".bold());
    println!("  {}", entry.recommendation);

    println!("\n{}", "How to fix".bold());
    println!("  {}", entry.help);

    println!("\n{}", "Configure".bold());
    println!(
        "  {}",
        format!(
            "[rules]\n  \"{}\" = \"off\" # or \"warn\" / \"error\"",
            entry.id
        )
        .dimmed()
    );
    println!(
        "  {}",
        format!("// {INLINE_DISABLE_NEXT_LINE} {}", entry.id).dimmed()
    );
    println!();
    0
}

fn run_rules_set(rule_query: &str, severity_str: &str) -> i32 {
    let Some(entry) = find_rule(rule_query) else {
        eprintln!("{} Unknown rule '{rule_query}'", "error:".red().bold());
        return 1;
    };
    let setting = match severity_str.trim().to_ascii_lowercase().as_str() {
        "off" => RuleSeveritySetting::Off,
        "warn" | "warning" => RuleSeveritySetting::Warn,
        "error" => RuleSeveritySetting::Error,
        other => {
            eprintln!(
                "{} Invalid severity '{other}'. Expected off | warn | error.",
                "error:".red().bold()
            );
            return 1;
        }
    };
    let cwd = Path::new(".");
    let boundary = discover_project(cwd)
        .map(|p| p.workspace_root)
        .unwrap_or_else(|_| cwd.to_path_buf());

    match update_rule_severity_config(cwd, &boundary, &entry.id, Some(setting)) {
        Ok(path) => {
            println!(
                "{} Set {} -> {} in {}",
                "✔".green().bold(),
                entry.id,
                severity_str,
                path.display()
            );
            0
        }
        Err(e) => {
            eprintln!("{} {e}", "error:".red().bold());
            1
        }
    }
}

fn run_rules_enable(rule_query: &str, severity: Option<&str>) -> i32 {
    if let Some(sev) = severity {
        return run_rules_set(rule_query, sev);
    }
    let Some(entry) = find_rule(rule_query) else {
        eprintln!("{} Unknown rule '{rule_query}'", "error:".red().bold());
        return 1;
    };
    let cwd = Path::new(".");
    let boundary = discover_project(cwd)
        .map(|p| p.workspace_root)
        .unwrap_or_else(|_| cwd.to_path_buf());

    match update_rule_severity_config(cwd, &boundary, &entry.id, None) {
        Ok(path) => {
            println!(
                "{} Enabled {} (default severity) in {}",
                "✔".green().bold(),
                entry.id,
                path.display()
            );
            0
        }
        Err(e) => {
            eprintln!("{} {e}", "error:".red().bold());
            1
        }
    }
}

fn run_rules_category(category_str: &str, severity_str: &str) -> i32 {
    // Parsed only to validate the category name; the update API takes the string.
    let Some(_category) = Category::from_str_insensitive(category_str) else {
        eprintln!(
            "{} Unknown category '{category_str}'. Expected one of: Security, Unsafe, Async, Correctness, Performance, Architecture, Maintainability.",
            "error:".red().bold()
        );
        return 1;
    };
    let setting = match severity_str.trim().to_ascii_lowercase().as_str() {
        "off" => RuleSeveritySetting::Off,
        "warn" | "warning" => RuleSeveritySetting::Warn,
        "error" => RuleSeveritySetting::Error,
        other => {
            eprintln!(
                "{} Invalid severity '{other}'. Expected off | warn | error.",
                "error:".red().bold()
            );
            return 1;
        }
    };
    let cwd = Path::new(".");
    let boundary = discover_project(cwd)
        .map(|p| p.workspace_root)
        .unwrap_or_else(|_| cwd.to_path_buf());

    match update_category_config(cwd, &boundary, category_str, Some(setting)) {
        Ok(path) => {
            println!(
                "{} Set category {} -> {} in {}",
                "✔".green().bold(),
                category_str,
                severity_str,
                path.display()
            );
            0
        }
        Err(e) => {
            eprintln!("{} {e}", "error:".red().bold());
            1
        }
    }
}

fn run_rules(category_filter: Option<&str>, as_json: bool, only_configured: bool) -> i32 {
    let project = discover_project(Path::new(".")).ok();
    let cat_filter = category_filter.and_then(Category::from_str_insensitive);
    let configured_keys: std::collections::HashSet<String> = if only_configured {
        project
            .as_ref()
            .and_then(|p| {
                load_config(&p.root_dir, &p.workspace_root)
                    .ok()
                    .map(|loaded| loaded.config)
            })
            .map(|cfg| {
                cfg.rules
                    .keys()
                    .chain(cfg.categories.keys())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    } else {
        std::collections::HashSet::new()
    };

    let filtered: Vec<_> = RULE_REGISTRY
        .iter()
        .filter(|r| cat_filter.is_none_or(|c| r.category == c))
        .filter(|r| {
            !only_configured
                || configured_keys.contains(r.id.as_str())
                || configured_keys.contains(&format!("{}/{}", r.plugin, r.id))
        })
        .collect();
    if only_configured && filtered.is_empty() {
        println!("No rules are configured differently from the default in rust-nurse.toml.");
    }

    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&filtered) {
            println!("{json}");
        }
        return 0;
    }

    println!(
        "{:<34} {:<16} {:<8} {:<5} STATUS",
        "RULE", "CATEGORY", "SEVERITY", "TIER"
    );
    println!("{}", "-".repeat(78));
    for r in filtered {
        let status = match &project {
            Some(p) if should_enable_rule(r, p) => "enabled".green(),
            Some(_) => "gated".dimmed(),
            None => "available".normal(),
        };
        println!(
            "{:<34} {:<16} {:<8} {:<5} {}",
            r.id,
            r.category.as_str(),
            r.default_severity.as_str(),
            format!("{:?}", r.tier),
            status
        );
    }

    // Surface category-wide overrides too (they don't map to individual rules).
    if let Some(p) = &project {
        if let Ok(loaded) = load_config(&p.root_dir, &p.workspace_root) {
            if !loaded.config.categories.is_empty() {
                println!();
                println!("CATEGORY OVERRIDES");
                for (cat, setting) in &loaded.config.categories {
                    println!("  {cat:<14} -> {setting:?}");
                }
            }
        }
    }
    0
}

fn run_init() -> i32 {
    let path = Path::new(PRIMARY_CONFIG_FILENAME);
    if path.exists() {
        eprintln!("{PRIMARY_CONFIG_FILENAME} already exists.");
        // Still worth ensuring the cache dir is ignored for pre-existing configs
        // created before this behavior existed.
        ensure_cache_dir_ignored();
        return 1;
    }
    ensure_cache_dir_ignored();
    let template = format!(
        r#"# {APP_NAME} configuration
warnings = true
clippy = false
respectInlineDisables = true
maxFunctionLines = 100
maxFunctionArgs = 7
maxNestingDepth = 5

[rules]
# "no-lossy-as-cast" = "off"
# "no-unwrap-in-prod" = "error"

[ignore]
rules = []
files = ["**/generated/**", "**/target/**"]
"#
    );
    if let Err(e) = fs::write(path, template) {
        eprintln!("Failed to write {PRIMARY_CONFIG_FILENAME}: {e}");
        return 1;
    }
    println!("{} Created {PRIMARY_CONFIG_FILENAME}", "✔".green().bold());
    0
}

/// Adds the lint cache directory to `.gitignore` (creating the file if needed) so
/// `rust-nurse init` users do not accidentally commit scan caches.
fn ensure_cache_dir_ignored() {
    let gitignore = Path::new(".gitignore");
    let entry = format!("/{CACHE_DIR_NAME}/");
    let existing = fs::read_to_string(gitignore).unwrap_or_default();
    if existing
        .lines()
        .any(|line| line.trim().trim_start_matches('/') == CACHE_DIR_NAME)
    {
        return;
    }
    let was_empty = existing.is_empty();
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !was_empty {
        updated.push('\n');
    }
    updated.push_str(&format!("# rust-nurse lint cache\n{entry}\n"));
    if let Err(e) = fs::write(gitignore, updated) {
        eprintln!("note: could not update .gitignore ({e}); add `/{CACHE_DIR_NAME}/` manually.");
    } else {
        println!(
            "{} Added /{CACHE_DIR_NAME}/ to .gitignore",
            "✔".green().bold()
        );
    }
}

/// Renders the pull-request comment body from a JSON report. Used by the
/// generated CI workflow and the repo's GitHub Action; `ci comment` prints the
/// markdown so it can be tested locally without GitHub.
fn run_ci_comment(report_path: Option<&Path>) -> i32 {
    let raw = match report_path {
        Some(path) => fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!(
                "{} cannot read report {}: {e}",
                "error:".red().bold(),
                path.display()
            );
            String::new()
        }),
        None => {
            let mut buf = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf);
            buf
        }
    };
    if raw.trim().is_empty() {
        eprintln!("{} empty or unreadable report", "error:".red().bold());
        return 1;
    }
    let Ok(report) = serde_json::from_str::<JsonReportV3>(&raw) else {
        eprintln!(
            "{} not a valid rust-nurse JSON report (generate with `--json`)",
            "error:".red().bold()
        );
        return 1;
    };
    print!("{}", build_pr_comment(&report));
    0
}

fn build_pr_comment(report: &JsonReportV3) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "## \u{1fa7a} rust-nurse report");
    let _ = writeln!(out);
    if let (Some(score), Some(label)) = (report.summary.score, &report.summary.score_label) {
        let emoji = match score {
            85..=100 => "\u{2705}",
            65..=84 => "\u{26a0}\u{fe0f}",
            40..=64 => "\u{1f6a8}",
            _ => "\u{1f198}",
        };
        let _ = writeln!(out, "{emoji} **Health score: {score}/100 — {label}**");
    }
    let _ = writeln!(
        out,
        "**{} error(s)**, {} warning(s) across {} file(s) ({} scanned, mode: {:?})",
        report.summary.error_count,
        report.summary.warning_count,
        report.summary.affected_file_count,
        report.source_file_count,
        report.mode
    );
    if report.summary.total_diagnostic_count == 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "No issues found. \u{1f389}");
        return out;
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "### Top findings");
    let _ = writeln!(out);
    let errors: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .take(10)
        .collect();
    let warnings_preview: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .take(5)
        .collect();
    for d in errors.iter().chain(warnings_preview.iter()) {
        let icon = if d.severity == Severity::Error {
            "\u{274c}"
        } else {
            "\u{26a0}\u{fe0f}"
        };
        let _ = writeln!(out, "- {icon} `{}`:{} — {}", d.rule, d.line, d.message);
        let _ = writeln!(out, "  `{}`", d.file_path);
    }
    let shown = errors.len() + warnings_preview.len();
    let rest = report.summary.total_diagnostic_count.saturating_sub(shown);
    if rest > 0 {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "…and {rest} more (run `rust-nurse --no-tui` locally for the full list)."
        );
    }
    out
}

fn run_ci_install() -> i32 {
    let wf_dir = Path::new(".github/workflows");
    if let Err(e) = fs::create_dir_all(wf_dir) {
        eprintln!("Failed to create .github/workflows: {e}");
        return 1;
    }
    let wf_path = wf_dir.join(DEFAULT_WORKFLOW_FILENAME);
    let workflow = format!(
        r#"name: {APP_NAME}

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  {APP_NAME}:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - name: Install {APP_NAME}
        run: cargo install {APP_NAME}
      - name: Run {APP_NAME}
        run: >-
          {APP_NAME} --scope changed --base ${{{{ github.base_ref || 'main' }}}}
          --json --output-dir rust-nurse-artifacts
          --blocking error
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: rust-nurse-artifacts/{DEFAULT_SARIF_FILENAME}
      - name: Comment on pull request
        if: github.event_name == 'pull_request' && !cancelled()
        env:
          GH_TOKEN: ${{{{ github.token }}}}
        run: >-
          {APP_NAME} ci comment --report rust-nurse-artifacts/report.json
          | gh pr comment ${{{{ github.event.pull_request.number }}}}
          --body-file -
"#
    );
    if let Err(e) = fs::write(&wf_path, workflow) {
        eprintln!("Failed to write workflow: {e}");
        return 1;
    }
    println!("{} Created {}", "✔".green().bold(), wf_path.display());
    0
}
