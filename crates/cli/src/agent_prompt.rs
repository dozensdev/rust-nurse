use rust_nurse_core::brand::{APP_NAME, CACHE_DIR_NAME};
use rust_nurse_core::{Diagnostic, ProjectInfo, ScoreResult, Severity, Tier};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const TOP_RULE_GROUPS_CAP: usize = 10;
const MAX_FILES_PER_RULE: usize = 5;
const MIGRATION_SCALE_FILE_THRESHOLD: usize = 8;

pub fn build_agent_prompt(
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: Option<&ScoreResult>,
) -> String {
    let mut out = String::new();
    if diagnostics.is_empty() {
        let _ = writeln!(
            out,
            "No `{APP_NAME}` diagnostics found in `{}`.",
            project.name
        );
        return out;
    }

    let groups = group_diagnostics_by_rule(diagnostics);
    let shown_count = groups.len().min(TOP_RULE_GROUPS_CAP);
    let handoff_dir = write_diagnostics_directory(project, diagnostics, &groups);

    let _ = write!(
        out,
        "Review and fix the top {shown_count} `{APP_NAME}` {} in `{}`",
        if shown_count == 1 {
            "finding"
        } else {
            "findings"
        },
        project.name
    );
    if let Some(s) = score {
        let _ = write!(out, " (score: {}/100 - {})", s.score, s.label);
    }
    out.push_str(". Leave the rest for a follow-up.\n\n");

    let mut migration_buckets: Vec<(&str, usize)> = Vec::new();

    for (idx, g) in groups.iter().take(TOP_RULE_GROUPS_CAP).enumerate() {
        let rep = g.sites[0];
        let sev = match g.severity {
            Severity::Error => "ERROR",
            Severity::Warning => "WARN",
        };
        let tier = match g.tier {
            Tier::P0 => "P0",
            Tier::P1 => "P1",
            Tier::P2 => "P2",
            Tier::P3 => "P3",
        };
        let mut seen_files = BTreeSet::new();
        let mut unique_files: Vec<(&str, usize)> = Vec::new();
        for site in &g.sites {
            if seen_files.insert(site.file_path.as_str()) {
                unique_files.push((site.file_path.as_str(), site.line));
            }
        }
        let raw_title = rep.title.as_deref().unwrap_or(&g.rule_id);
        // Some diagnostic titles embed the first occurrence's file name
        // ("Secret in a/.env: Database Connection String"). When a group spans
        // several files, that name is misleading — strip it.
        let title = if unique_files.len() > 1 {
            raw_title
                .rsplit_once(": ")
                .map(|(_, rest)| rest)
                .unwrap_or(raw_title)
        } else {
            raw_title
        };
        let _ = writeln!(
            out,
            "{}. [{tier} {sev}] {}: {} (x{})",
            idx + 1,
            rep.category.as_str(),
            title,
            g.sites.len()
        );
        let _ = writeln!(out, "   Rule: {}", g.rule_id);
        let _ = writeln!(out, "   Why: {}", rep.message);
        let _ = writeln!(out, "   Fix: {}", rep.help);
        for (file_path, line) in unique_files.iter().take(MAX_FILES_PER_RULE) {
            if *line > 0 {
                let _ = writeln!(out, "   - {file_path}:{line}");
            } else {
                let _ = writeln!(out, "   - {file_path}");
            }
        }
        if unique_files.len() > MAX_FILES_PER_RULE {
            let _ = writeln!(
                out,
                "   - +{} more files",
                unique_files.len() - MAX_FILES_PER_RULE
            );
        }
        if unique_files.len() >= MIGRATION_SCALE_FILE_THRESHOLD {
            let _ = writeln!(
                out,
                "   Migration-scale ({} files): fix a representative sample, confirm the pattern holds, and ask before changing all remaining files in one pass.",
                unique_files.len()
            );
            migration_buckets.push((title, unique_files.len()));
        }
    }

    out.push('\n');
    if let Some(dir) = handoff_dir {
        let _ = writeln!(
            out,
            "Full results for all {} issues (diagnostics.json + per-rule .txt): {}\n",
            diagnostics.len(),
            dir.display()
        );
    }

    let _ = writeln!(
        out,
        "Read each file and fix the root cause - do not suppress or silence rules.\n"
    );
    let _ = writeln!(
        out,
        "Verify against the real tool after fixing:\n```sh\ncargo test --workspace\n{APP_NAME} --no-tui\n```\n"
    );

    if groups.len() > TOP_RULE_GROUPS_CAP {
        let remaining_rules = groups.len() - TOP_RULE_GROUPS_CAP;
        let _ = writeln!(
            out,
            "({remaining_rules} lower-priority rule group(s) omitted to keep context small; see full results directory above.)\n"
        );
    }
    if !migration_buckets.is_empty() {
        let _ = writeln!(
            out,
            "Stop after this pass. Summarize the remaining findings for a follow-up."
        );
    } else {
        let _ = writeln!(
            out,
            "Stop after this pass and summarize what was fixed and any remaining findings."
        );
    }

    out
}

struct PromptRuleGroup<'a> {
    rule_id: String,
    tier: Tier,
    severity: Severity,
    sites: Vec<&'a Diagnostic>,
}

fn group_diagnostics_by_rule<'a>(diagnostics: &'a [Diagnostic]) -> Vec<PromptRuleGroup<'a>> {
    let mut map: BTreeMap<String, Vec<&'a Diagnostic>> = BTreeMap::new();
    for d in diagnostics {
        map.entry(d.full_rule_id()).or_default().push(d);
    }

    let mut groups: Vec<PromptRuleGroup<'a>> = map
        .into_iter()
        .map(|(rule_id, sites)| {
            let tier = sites.iter().map(|s| s.tier).min().unwrap_or(Tier::P3);
            let severity = if sites.iter().any(|s| s.severity == Severity::Error) {
                Severity::Error
            } else {
                Severity::Warning
            };
            PromptRuleGroup {
                rule_id,
                tier,
                severity,
                sites,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| b.sites.len().cmp(&a.sites.len()))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    groups
}

fn write_diagnostics_directory(
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    groups: &[PromptRuleGroup<'_>],
) -> Option<PathBuf> {
    let dir = project.workspace_root.join(CACHE_DIR_NAME).join("handoff");
    fs::create_dir_all(&dir).ok()?;

    if let Ok(json) = serde_json::to_string_pretty(diagnostics) {
        let _ = fs::write(dir.join("diagnostics.json"), json);
    }

    for g in groups {
        let safe_name = g.rule_id.replace(['/', '\\', ':'], "_");
        let mut txt = String::new();
        let _ = writeln!(txt, "{} ({} occurrences)\n", g.rule_id, g.sites.len());
        for s in &g.sites {
            let _ = writeln!(
                txt,
                "{}:{}:{} - {}",
                s.file_path, s.line, s.column, s.message
            );
        }
        let _ = fs::write(dir.join(format!("{safe_name}.txt")), txt);
    }

    Some(dir)
}

pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    let candidates: &[(&str, &[&str])] = &[("clip", &[])];
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    for (cmd, args) in candidates {
        if let Ok(mut child) = Command::new(cmd)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            if let Ok(status) = child.wait() {
                if status.success() {
                    return Ok(());
                }
            }
        }
    }

    Err("No clipboard utility available".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_nurse_core::Category;

    #[test]
    fn groups_caps_files_and_writes_handoff_dir() {
        let temp = tempfile::tempdir().unwrap();
        let project = ProjectInfo {
            root_dir: temp.path().to_path_buf(),
            workspace_root: temp.path().to_path_buf(),
            name: "demo".to_string(),
            is_workspace: false,
            rust_edition: "2024".to_string(),
            crates: vec![],
            capabilities: BTreeSet::new(),
            source_file_count: 10,
            has_cargo_lock: true,
        };

        let diags: Vec<Diagnostic> = (0..10)
            .map(|i| Diagnostic {
                file_path: format!("src/mod_{i}.rs"),
                plugin: APP_NAME.to_string(),
                rule: "no-clone-in-loop".to_string(),
                severity: Severity::Warning,
                category: Category::Performance,
                tier: Tier::P2,
                title: Some("Avoid .clone() inside hot loops".to_string()),
                message: "`.clone()` inside loop".to_string(),
                help: "Borrow instead.".to_string(),
                line: i + 1,
                column: 5,
                end_line: None,
                end_column: None,
                file_context: None,
                code_snippet: None,
            })
            .collect();

        let prompt = build_agent_prompt(&project, &diags, None);
        assert!(prompt.contains("(x10)"));
        assert!(prompt.contains("+5 more files"));
        assert!(prompt.contains("Migration-scale (10 files)"));
        assert!(
            temp.path()
                .join(CACHE_DIR_NAME)
                .join("handoff/diagnostics.json")
                .is_file()
        );
        assert!(
            temp.path()
                .join(CACHE_DIR_NAME)
                .join("handoff/rust-nurse_no-clone-in-loop.txt")
                .is_file()
        );
    }
}
