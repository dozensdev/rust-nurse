use colored::Colorize;
use rust_nurse_core::brand::APP_NAME;
use rust_nurse_core::{
    BlockingLevel, Diagnostic, ProjectInfo, ScoreResult, Severity, SuppressedRuleCount,
    compute_potential_score,
};
use rust_nurse_rules::find_rule;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

pub fn print_terminal_report(
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: Option<&ScoreResult>,
    suppressed: &[SuppressedRuleCount],
    elapsed_ms: u128,
    compact: bool,
) {
    println!();
    if let Some(s) = score {
        let score_line = format!(
            "{} / 100 {}  ·  {}  ({} v{})",
            s.score,
            s.label,
            project.name,
            APP_NAME,
            env!("CARGO_PKG_VERSION")
        );
        let colored_score = match s.score {
            85..=100 => score_line.green().bold(),
            65..=84 => score_line.yellow().bold(),
            _ => score_line.red().bold(),
        };
        println!("{colored_score}");
        println!("{}", render_score_bar(s.score, 28));

        let potential = compute_potential_score(diagnostics, project.source_file_count);
        if potential > s.score {
            println!(
                "Fix P0/P1 issues to reach {}/100 ({})",
                potential.to_string().yellow().bold(),
                format!("+{}", potential - s.score).yellow()
            );
        }
    } else {
        println!(
            "{} {}  ·  {}",
            APP_NAME.bold().cyan(),
            format!("v{}", env!("CARGO_PKG_VERSION")).dimmed(),
            project.name.bold()
        );
    }

    let errors = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    let warnings = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let affected_files: HashSet<&str> = diagnostics.iter().map(|d| d.file_path.as_str()).collect();

    if diagnostics.is_empty() {
        println!(
            "\n{} No issues found across {} Rust files in {}ms.\n",
            "✔".green().bold(),
            project.source_file_count,
            elapsed_ms
        );
        return;
    }

    println!();
    let mut by_file: BTreeMap<&str, Vec<&Diagnostic>> = BTreeMap::new();
    for diag in diagnostics {
        by_file
            .entry(diag.file_path.as_str())
            .or_default()
            .push(diag);
    }

    for (file_path, file_diags) in by_file {
        println!("{}", file_path.underline().bold());
        for d in file_diags {
            let sev_badge = match d.severity {
                Severity::Error => "✖".red().bold(),
                Severity::Warning => "!".yellow().bold(),
            };
            let title = d.title.as_deref().unwrap_or(&d.rule);
            let loc = format!("{}:{}", d.line, d.column).dimmed();
            let rule_id = format!("[{}/{}]", d.plugin, d.rule).dimmed();

            if compact {
                println!("  {loc}  {sev_badge}  {}  {rule_id}", d.message);
                println!("         {} {}", "Fix:".cyan(), d.help.dimmed());
                continue;
            }

            println!(
                "  {sev_badge} {}  {}  {rule_id}",
                title.bold(),
                format!("({} · {})", d.category.as_str(), loc).dimmed()
            );
            println!("    {} {}", "Impact".cyan().bold(), d.category.impact());
            let why_text = find_rule(&d.rule)
                .map(|m| format!("{} {}", d.message, m.recommendation))
                .unwrap_or_else(|| d.message.clone());
            println!("    {}    {}", "Why".cyan().bold(), why_text);
            print_code_frame_with_caret(
                &project.workspace_root,
                &d.file_path,
                d.line,
                d.column,
                "    ",
            );
            println!("    {}    {}", "Fix".green().bold(), d.help);
            println!();
        }
    }

    println!(
        "{}",
        format!(
            "Summary: {} error(s), {} warning(s) across {} file(s) ({} scanned in {}ms)",
            errors,
            warnings,
            affected_files.len(),
            project.source_file_count,
            elapsed_ms
        )
        .bold()
    );

    if !suppressed.is_empty() {
        let total_suppressed: usize = suppressed.iter().map(|s| s.count).sum();
        println!(
            "{}",
            format!("Suppressed: {total_suppressed} diagnostic(s) via config/inline").dimmed()
        );
    }
    println!();
}

fn render_score_bar(score: u32, width: usize) -> String {
    let score_usize = usize::try_from(score).unwrap_or(0);
    let filled = ((score_usize * width) / 100).min(width);
    let empty = width.saturating_sub(filled);
    let bar_filled = "█".repeat(filled);
    let bar_empty = "░".repeat(empty);
    let colored_filled = match score {
        85..=100 => bar_filled.green(),
        65..=84 => bar_filled.yellow(),
        _ => bar_filled.red(),
    };
    format!("{colored_filled}{}", bar_empty.dimmed())
}

pub fn print_code_frame_with_caret(
    workspace_root: &Path,
    rel_path: &str,
    target_line: usize,
    target_col: usize,
    indent: &str,
) {
    if target_line == 0 {
        return;
    }
    let full = workspace_root.join(rel_path);
    if !full.starts_with(workspace_root) {
        return;
    }
    let Ok(content) = fs::read_to_string(&full) else {
        return;
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = target_line.saturating_sub(1).max(1);
    let end = (target_line + 1).min(lines.len());
    for ln in start..=end {
        if let Some(text) = lines.get(ln - 1) {
            if ln == target_line {
                println!("{indent}{} {:>4} | {}", ">".red().bold(), ln, text);
                let col_pad = " ".repeat(target_col.saturating_sub(1).min(text.len()));
                println!(
                    "{indent}       {} {col_pad}{}",
                    "|".dimmed(),
                    "^".red().bold()
                );
            } else {
                println!(
                    "{indent}  {:>4} | {}",
                    ln.to_string().dimmed(),
                    text.dimmed()
                );
            }
        }
    }
}

pub fn resolve_exit_code(
    diagnostics: &[Diagnostic],
    blocking: BlockingLevel,
    warning_exit_code: Option<u8>,
) -> i32 {
    let has_errors = diagnostics.iter().any(|d| d.severity == Severity::Error);
    let has_warnings = diagnostics.iter().any(|d| d.severity == Severity::Warning);

    match blocking {
        BlockingLevel::None => 0,
        BlockingLevel::Error => {
            if has_errors {
                1
            } else if has_warnings {
                warning_exit_code.map(i32::from).unwrap_or(0)
            } else {
                0
            }
        }
        BlockingLevel::Warning => {
            if has_errors || has_warnings {
                1
            } else {
                0
            }
        }
    }
}
