use rust_nurse_core::{Category, Diagnostic, ProjectInfo, Severity, Tier};
use serde::Deserialize;
use std::process::Command;

#[derive(Debug, Deserialize)]
struct CargoJsonLine {
    reason: Option<String>,
    message: Option<CompilerMessage>,
}

#[derive(Debug, Deserialize)]
struct CompilerMessage {
    message: String,
    level: String,
    code: Option<CompilerCode>,
    spans: Vec<CompilerSpan>,
}

#[derive(Debug, Deserialize)]
struct CompilerCode {
    code: String,
}

#[derive(Debug, Deserialize)]
struct CompilerSpan {
    file_name: String,
    line_start: usize,
    line_end: usize,
    column_start: usize,
    column_end: usize,
    is_primary: bool,
}

pub fn run_clippy(project: &ProjectInfo) -> Vec<Diagnostic> {
    let output = match Command::new("cargo")
        .args([
            "clippy",
            "--message-format=json",
            "--quiet",
            "--all-targets",
        ])
        .current_dir(&project.workspace_root)
        .output()
    {
        Ok(out) => out,
        Err(_) => return Vec::new(),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut diagnostics = Vec::new();

    for line in stdout.lines() {
        let Ok(parsed) = serde_json::from_str::<CargoJsonLine>(line) else {
            continue;
        };
        if parsed.reason.as_deref() != Some("compiler-message") {
            continue;
        }
        let Some(msg) = parsed.message else {
            continue;
        };

        let severity = match msg.level.as_str() {
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            _ => continue,
        };

        let Some(span) = msg
            .spans
            .iter()
            .find(|s| s.is_primary)
            .or_else(|| msg.spans.first())
        else {
            continue;
        };

        let rule_code = msg
            .code
            .as_ref()
            .map(|c| c.code.clone())
            .unwrap_or_else(|| "rustc".to_string());

        let (plugin, rule) = if let Some(stripped) = rule_code.strip_prefix("clippy::") {
            ("clippy".to_string(), stripped.to_string())
        } else {
            ("rustc".to_string(), rule_code)
        };

        let category = categorize_clippy_rule(&rule);
        let tier = match severity {
            Severity::Error => Tier::P1,
            Severity::Warning => Tier::P2,
        };

        diagnostics.push(Diagnostic {
            file_path: span.file_name.replace('\\', "/"),
            plugin,
            rule,
            severity,
            category,
            tier,
            title: None,
            message: msg.message,
            help: "Address the Clippy/compiler diagnostic or suppress explicitly if intentional."
                .to_string(),
            line: span.line_start,
            column: span.column_start,
            end_line: Some(span.line_end),
            end_column: Some(span.column_end),
            file_context: None,
            code_snippet: None,
        });
    }

    diagnostics
}

fn categorize_clippy_rule(rule: &str) -> Category {
    if rule.contains("unwrap") || rule.contains("panic") || rule.contains("indexing") {
        Category::Correctness
    } else if rule.contains("perf")
        || rule.contains("clone")
        || rule.contains("iter")
        || rule.contains("vec")
    {
        Category::Performance
    } else if rule.contains("unsafe") || rule.contains("transmute") {
        Category::Unsafe
    } else if rule.contains("async") || rule.contains("await") || rule.contains("mutex") {
        Category::Async
    } else {
        Category::Maintainability
    }
}
