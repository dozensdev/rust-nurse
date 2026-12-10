use rust_nurse_core::{Category, Diagnostic, ProjectInfo, Severity, Tier};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

#[derive(Debug, Deserialize)]
struct CargoLock {
    package: Option<Vec<LockPackage>>,
}

#[derive(Debug, Deserialize)]
struct LockPackage {
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct CargoAuditReport {
    vulnerabilities: Option<AuditVulns>,
}

#[derive(Debug, Deserialize)]
struct AuditVulns {
    list: Vec<AuditVulnEntry>,
}

#[derive(Debug, Deserialize)]
struct AuditVulnEntry {
    advisory: AuditAdvisory,
    package: LockPackage,
}

#[derive(Debug, Deserialize)]
struct AuditAdvisory {
    id: String,
    title: String,
    url: Option<String>,
}

pub fn run_supply_chain_checks(project: &ProjectInfo, offline: bool) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let lock_path = project.workspace_root.join("Cargo.lock");

    if lock_path.is_file() {
        if let Ok(raw) = fs::read_to_string(&lock_path) {
            if let Ok(lock) = toml::from_str::<CargoLock>(&raw) {
                if let Some(packages) = lock.package {
                    let mut versions_by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                    for pkg in packages {
                        versions_by_name
                            .entry(pkg.name)
                            .or_default()
                            .insert(pkg.version);
                    }

                    let duplicate_count = versions_by_name
                        .values()
                        .filter(|vers| vers.len() > 1)
                        .count();

                    if duplicate_count >= 10 {
                        diagnostics.push(Diagnostic {
                            file_path: "Cargo.lock".to_string(),
                            plugin: rust_nurse_core::brand::APP_NAME.to_string(),
                            rule: "duplicate-crate-versions".to_string(),
                            severity: Severity::Warning,
                            category: Category::Performance,
                            tier: Tier::P3,
                            title: Some("Multiple duplicate crate versions in Cargo.lock".to_string()),
                            message: format!(
                                "{duplicate_count} crates have multiple versions resolved in Cargo.lock, increasing compile times and binary size."
                            ),
                            help: "Run `cargo tree -d` to inspect duplicate dependencies and align versions.".to_string(),
                            line: 1,
                            column: 1,
                            end_line: None,
                            end_column: None,
                            file_context: None,
                            code_snippet: None,
                        });
                    }
                }
            }
        }
    }

    if !offline {
        diagnostics.extend(try_cargo_audit(project));
        diagnostics.extend(try_cargo_deny(project));
    }

    diagnostics
}

pub fn missing_supply_chain_tools(project: &ProjectInfo, offline: bool) -> Vec<&'static str> {
    if offline {
        return Vec::new();
    }
    let mut missing = Vec::new();
    if project.has_cargo_lock && !tool_available("cargo", &["audit", "--version"]) {
        missing.push("cargo-audit");
    }
    if project.workspace_root.join("deny.toml").is_file()
        && !tool_available("cargo", &["deny", "--version"])
    {
        missing.push("cargo-deny");
    }
    missing
}

fn tool_available(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn try_cargo_deny(project: &ProjectInfo) -> Vec<Diagnostic> {
    if !project.workspace_root.join("deny.toml").is_file() {
        return Vec::new();
    }
    let Ok(output) = Command::new("cargo")
        .args(["deny", "check", "--format", "json"])
        .current_dir(&project.workspace_root)
        .output()
    else {
        return Vec::new();
    };

    let mut diagnostics = Vec::new();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for line in stdout.lines().chain(stderr.lines()) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("type").and_then(|v| v.as_str()) != Some("diagnostic") {
            continue;
        }
        let Some(fields) = val.get("fields") else {
            continue;
        };
        let severity_str = fields
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("warning");
        let severity = if severity_str == "error" {
            Severity::Error
        } else {
            Severity::Warning
        };
        let message = fields
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("cargo-deny policy violation")
            .to_string();
        let code = fields
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("deny")
            .to_string();

        diagnostics.push(Diagnostic {
            file_path: "deny.toml".to_string(),
            plugin: "cargo-deny".to_string(),
            rule: code,
            severity,
            category: Category::Security,
            tier: if severity == Severity::Error {
                Tier::P0
            } else {
                Tier::P2
            },
            title: Some("cargo-deny policy check".to_string()),
            message,
            help: "Review `deny.toml` policy or update the offending dependency.".to_string(),
            line: 1,
            column: 1,
            end_line: None,
            end_column: None,
            file_context: None,
            code_snippet: None,
        });
    }
    diagnostics
}

fn try_cargo_audit(project: &ProjectInfo) -> Vec<Diagnostic> {
    let Ok(output) = Command::new("cargo")
        .args(["audit", "--json", "--quiet"])
        .current_dir(&project.workspace_root)
        .output()
    else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let Ok(report) = serde_json::from_str::<CargoAuditReport>(&stdout) else {
        return Vec::new();
    };

    let Some(vulns) = report.vulnerabilities else {
        return Vec::new();
    };

    vulns
        .list
        .into_iter()
        .map(|entry| Diagnostic {
            file_path: "Cargo.lock".to_string(),
            plugin: "cargo-audit".to_string(),
            rule: entry.advisory.id.clone(),
            severity: Severity::Error,
            category: Category::Security,
            tier: Tier::P0,
            title: Some(format!(
                "{}: {} {}",
                entry.advisory.id, entry.package.name, entry.package.version
            )),
            message: entry.advisory.title,
            help: entry
                .advisory
                .url
                .unwrap_or_else(|| "Run `cargo update` to upgrade the affected crate.".to_string()),
            line: 1,
            column: 1,
            end_line: None,
            end_column: None,
            file_context: None,
            code_snippet: None,
        })
        .collect()
}
