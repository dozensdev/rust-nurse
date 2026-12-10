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
    APP_NAME, DEFAULT_SARIF_FILENAME, DEFAULT_WORKFLOW_FILENAME, INLINE_DISABLE_NEXT_LINE,
    PRIMARY_CONFIG_FILENAME,
};
use rust_nurse_core::cache::{WholeScanCache, hash_bytes};
use rust_nurse_core::git::{
    get_changed_line_ranges, get_changed_rust_files, get_git_info, get_staged_rust_files,
    get_worktree_fingerprint,
};
use rust_nurse_core::{
    BlockingLevel, Category, DiagnosticPipeline, JsonReportDiffInfo, JsonReportMode, JsonReportV3,
    LocalScoreEngine, RuleSeveritySetting, ScoreEngine, build_json_report, build_sarif_report,
    discover_project, filter_new_against_baseline, list_rust_source_files, load_config,
    normalize_path, update_rule_severity_config,
};
use rust_nurse_rules::{RULE_REGISTRY, apply_safe_fixes, find_rule, should_enable_rule};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = APP_NAME,
    version,
    about = "Scan Rust projects for security, async, performance, correctness, and maintainability issues"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Directory or .rs files to scan (defaults to current directory)
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Scan scope: full project, changed files, or changed lines only
    #[arg(long, value_enum, default_value_t = ScopeArg::Full)]
    scope: ScopeArg,

    /// Base branch for --scope changed/lines
    #[arg(long, default_value = "main")]
    base: String,

    /// Filter workspace scan to specific crate names or paths (comma-separated)
    #[arg(long, value_delimiter = ',')]
    project: Vec<String>,

    /// Apply safe, semantics-preserving auto-fixes (no-dbg-macro, no-vec-collect-len)
    #[arg(long)]
    fix: bool,

    /// Print a prioritized fix prompt for AI coding agents and exit
    #[arg(long)]
    agent_prompt: bool,

    /// Disable interactive TUI and print report directly to stdout
    #[arg(long)]
    no_tui: bool,

    /// Compact one-line-per-diagnostic headless output
    #[arg(long)]
    compact: bool,

    /// Show rich Impact / Code Frame / Fix narrative for every diagnostic (now default)
    #[arg(short, long)]
    verbose: bool,

    /// Scan only git-staged .rs files (pre-commit hook mode)
    #[arg(long)]
    staged: bool,

    /// Output machine-readable JsonReportV3 JSON
    #[arg(long)]
    json: bool,

    /// Output SARIF v2.1.0 JSON (for GitHub Code Scanning / SAST)
    #[arg(long)]
    sarif: bool,

    /// Compare against a previous JsonReportV3 baseline and report only new issues
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Write report.json and rust-nurse.sarif artifacts to a directory
    #[arg(long, value_name = "DIR")]
    output_dir: Option<PathBuf>,

    /// Print only the numeric health score (0-100)
    #[arg(long)]
    score: bool,

    /// Skip health score calculation
    #[arg(long)]
    no_score: bool,

    /// Hide warning-level diagnostics
    #[arg(long)]
    no_warnings: bool,

    /// Disable per-file lint cache
    #[arg(long)]
    no_cache: bool,

    /// Ignore inline `// rust-nurse-disable-*` comments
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

    /// Minimum severity that causes a non-zero exit code
    #[arg(long, value_enum, default_value_t = BlockingArg::Error)]
    blocking: BlockingArg,

    /// Optional exit code (2-255) when non-blocking warnings are present
    #[arg(long)]
    warning_exit_code: Option<u8>,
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
}

#[derive(Subcommand)]
enum CiAction {
    /// Write .github/workflows/rust-nurse.yml
    Install,
}

fn main() {
    let cli = Cli::parse();
    let exit_code = match &cli.command {
        Some(Commands::Why { target }) => run_why(target),
        Some(Commands::Rules(args)) => match &args.action {
            Some(RulesAction::Explain { rule, json }) => run_rules_explain(rule, *json),
            Some(RulesAction::Disable { rule }) => run_rules_set(rule, "off"),
            Some(RulesAction::Enable { rule, severity }) => {
                run_rules_enable(rule, severity.as_deref())
            }
            Some(RulesAction::Set { rule, severity }) => run_rules_set(rule, severity),
            Some(RulesAction::List { category, json }) => run_rules(category.as_deref(), *json),
            None => run_rules(args.category.as_deref(), args.json),
        },
        Some(Commands::Init) => run_init(),
        Some(Commands::Ci {
            action: CiAction::Install,
        }) => run_ci_install(),
        Some(Commands::Install { dry_run, no_hook }) => {
            install_agent_skills_and_hook(*dry_run, *no_hook)
        }
        None => run_scan(&cli),
    };
    process::exit(exit_code);
}

fn run_scan(cli: &Cli) -> i32 {
    let start = Instant::now();
    let target_dir = resolve_target_dir(&cli.paths);

    let project = match discover_project(&target_dir) {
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

    let (mut files, mode, diff_info) = match select_scan_files(cli, &project.root_dir) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("{} {e}", "error:".red().bold());
            return 1;
        }
    };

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

        if selected_roots.is_empty() {
            eprintln!(
                "{} No matching workspace crates for --project {:?}",
                "error:".red().bold(),
                cli.project
            );
            return 1;
        }
        files.retain(|f| selected_roots.iter().any(|root| f.starts_with(root)));
    }

    let run_clippy = cli.clippy || config.clippy.unwrap_or(false);
    let is_diff_mode = matches!(mode, JsonReportMode::Diff | JsonReportMode::Staged);
    let can_use_whole_cache = !cli.no_cache
        && !cli.fix
        && cli.project.is_empty()
        && cli.paths.is_empty()
        && matches!(mode, JsonReportMode::Full)
        && project.root_dir == project.workspace_root
        && !files.is_empty();

    let whole_cache_key = if can_use_whole_cache {
        get_worktree_fingerprint(&project.workspace_root).map(|wt| {
            let cfg_str = serde_json::to_string(&config).unwrap_or_default();
            hash_bytes(
                format!(
                    "{}|{}|{}|{}|{}|{}",
                    env!("CARGO_PKG_VERSION"),
                    project.root_dir.to_string_lossy(),
                    wt,
                    cfg_str,
                    run_clippy,
                    cli.offline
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
        match get_changed_line_ranges(&project.workspace_root, &cli.base) {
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
        if fix_summary.fixes_applied > 0 && !cli.json && !cli.sarif && !cli.score {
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
                if !cli.json && !cli.sarif && !cli.score && hidden_count > 0 {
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

    if cli.score {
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
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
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
) -> rust_nurse_core::Result<(Vec<PathBuf>, JsonReportMode, Option<JsonReportDiffInfo>)> {
    if cli.staged {
        let staged = get_staged_rust_files(root_dir)?;
        let files: Vec<PathBuf> = staged.into_iter().collect();
        return Ok((files, JsonReportMode::Staged, None));
    }

    if matches!(cli.scope, ScopeArg::Changed | ScopeArg::Lines) {
        let changed = get_changed_rust_files(root_dir, &cli.base)?;
        let git_info = get_git_info(root_dir);
        let diff_info = JsonReportDiffInfo {
            base_branch: cli.base.clone(),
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
    let raw_diags = rust_nurse_rules::scan_files(&project, &config, &[abs_file], false);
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

fn run_rules(category_filter: Option<&str>, as_json: bool) -> i32 {
    let project = discover_project(Path::new(".")).ok();
    let cat_filter = category_filter.and_then(Category::from_str_insensitive);

    let filtered: Vec<_> = RULE_REGISTRY
        .iter()
        .filter(|r| cat_filter.is_none_or(|c| r.category == c))
        .collect();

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
    0
}

fn run_init() -> i32 {
    let path = Path::new(PRIMARY_CONFIG_FILENAME);
    if path.exists() {
        eprintln!("{PRIMARY_CONFIG_FILENAME} already exists.");
        return 1;
    }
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
        run: {APP_NAME} --scope changed --base ${{{{ github.base_ref || 'main' }}}}
"#
    );
    if let Err(e) = fs::write(&wf_path, workflow) {
        eprintln!("Failed to write workflow: {e}");
        return 1;
    }
    println!("{} Created {}", "✔".green().bold(), wf_path.display());
    0
}
