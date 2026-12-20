use regex::Regex;
use rust_nurse_core::brand::APP_NAME;
use rust_nurse_core::{Category, Diagnostic, FileContext, Severity, Tier, classify_file_context};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

static SECRET_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "AWS Access Key ID",
            Regex::new(r#"\bAKIA[0-9A-Z]{16}\b"#).expect("valid aws regex"),
        ),
        (
            "GitHub Personal Access Token",
            Regex::new(r#"\bgh[pousr]_[A-Za-z0-9_]{36,}\b"#).expect("valid gh pat regex"),
        ),
        (
            "GitHub Fine-Grained PAT",
            Regex::new(r#"\bgithub_pat_[A-Za-z0-9_]{22,}\b"#).expect("valid gh fg pat regex"),
        ),
        (
            "Private Key Block",
            Regex::new(r#"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"#)
                .expect("valid private key regex"),
        ),
        (
            "Stripe Secret Key",
            Regex::new(r#"\bsk_live_[0-9a-zA-Z]{24,}\b"#).expect("valid stripe regex"),
        ),
        (
            "Slack Token",
            Regex::new(r#"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"#).expect("valid slack regex"),
        ),
        (
            "JWT Token",
            Regex::new(r#"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"#)
                .expect("valid jwt regex"),
        ),
        (
            "Basic Auth Header",
            Regex::new(r#"(?i)\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}"#)
                .expect("valid basic auth regex"),
        ),
        (
            "Database Connection String",
            Regex::new(
                r#"(?i)\b(?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^:\s/]+:[^@\s]{4,}@[^\s"']+"#,
            )
            .expect("valid db uri regex"),
        ),
        (
            "Hardcoded Credential Assignment",
            Regex::new(
                r#"(?i)\b(?:db_?password|password|passwd|secret_?key|api_?key|access_?token|auth_?token|jwt_?secret|private_?key)\b\s*(?::\s*&?str\s*)?=\s*["']([^"'\s]{8,})["']"#,
            )
            .expect("valid generic secret regex"),
        ),
    ]
});

static ENV_SECRET_KEY_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|AWS_SECRET|AWS_ACCESS_KEY_ID)[A-Z0-9_]*)\s*=\s*["']?([^\s"'#]{6,})["']?"#,
    )
    .expect("valid env secret regex")
});

static CONFIG_SECRET_KV_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)["']?([a-z0-9_]*(?:password|passwd|secret_?key|api_?key|access_?token|auth_?token|jwt_?secret|private_?key|db_?password)[a-z0-9_]*)["']?\s*[:=]\s*["']([^"'\s]{8,})["']"#,
    )
    .expect("valid config secret kv regex")
});

pub fn scan_secrets_in_source(rel_path: &str, source: &str) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    if matches!(
        classify_file_context(rel_path),
        Some(FileContext::Test | FileContext::Bench | FileContext::Example)
    ) {
        return diagnostics;
    }
    let normalized = rel_path.replace('\\', "/").to_ascii_lowercase();
    if normalized
        .split('/')
        .any(|seg| seg == "fixtures" || seg == "mocks" || seg == "testdata")
    {
        return diagnostics;
    }

    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        for (name, regex) in SECRET_PATTERNS.iter() {
            if let Some(caps) = regex.captures(line) {
                let full_match = caps.get(0).expect("group 0 always exists");
                if *name == "Hardcoded Credential Assignment" {
                    if let Some(val) = caps.get(1) {
                        if is_placeholder_secret(val.as_str()) {
                            continue;
                        }
                    }
                } else if is_placeholder_secret(full_match.as_str()) {
                    // Token patterns (AWS keys, JWTs, PATs, ...) also honor the
                    // known-benign sentinel list (e.g. AWS doc example keys).
                    continue;
                }
                diagnostics.push(Diagnostic {
                    file_path: rel_path.to_string(),
                    plugin: APP_NAME.to_string(),
                    rule: "no-hardcoded-secrets".to_string(),
                    severity: Severity::Error,
                    category: Category::Security,
                    tier: Tier::P0,
                    title: Some(format!("Hardcoded {name} detected")),
                    message: format!("Potential {name} literal found in source code."),
                    help: "Move credentials to environment variables or a secret manager."
                        .to_string(),
                    line: idx + 1,
                    column: full_match.start() + 1,
                    end_line: Some(idx + 1),
                    end_column: Some(full_match.end() + 1),
                    file_context: None,
                    code_snippet: Some(trimmed.to_string()),
                });
            }
        }
    }

    diagnostics
}

pub fn scan_env_files(workspace_root: &Path) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut env_files = Vec::new();
    collect_env_files(workspace_root, workspace_root, &mut env_files);

    for (filename, path) in env_files {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            for (name, regex) in SECRET_PATTERNS
                .iter()
                .filter(|(n, _)| *n != "Hardcoded Credential Assignment")
            {
                if let Some(m) = regex.find(line) {
                    if is_placeholder_secret(m.as_str()) {
                        continue;
                    }
                    diagnostics.push(Diagnostic {
                        file_path: filename.clone(),
                        plugin: APP_NAME.to_string(),
                        rule: "no-hardcoded-secrets".to_string(),
                        severity: Severity::Error,
                        category: Category::Security,
                        tier: Tier::P0,
                        title: Some(format!("Secret in {filename}: {name}")),
                        message: format!("Potential {name} committed in `{filename}`."),
                        help: "Add `.env*` to `.gitignore`, remove from git history, and rotate credentials.".to_string(),
                        line: idx + 1,
                        column: m.start() + 1,
                        end_line: Some(idx + 1),
                        end_column: Some(m.end() + 1),
                        file_context: None,
                        code_snippet: None,
                    });
                }
            }
            if let Some(caps) = ENV_SECRET_KEY_REGEX.captures(line) {
                if let (Some(key), Some(val)) = (caps.get(1), caps.get(2)) {
                    if !is_placeholder_secret(val.as_str()) {
                        diagnostics.push(Diagnostic {
                            file_path: filename.clone(),
                            plugin: APP_NAME.to_string(),
                            rule: "no-hardcoded-secrets".to_string(),
                            severity: Severity::Error,
                            category: Category::Security,
                            tier: Tier::P0,
                            title: Some(format!("Credential in {filename}")),
                            message: format!(
                                "Secret `{}` found in `{filename}`.",
                                key.as_str()
                            ),
                            help: "Keep real secrets out of `.env` files in the repo and use `.env.example` with placeholders.".to_string(),
                            line: idx + 1,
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

    diagnostics
}

fn collect_env_files(
    workspace_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                "target"
                    | ".git"
                    | "node_modules"
                    | "vendor"
                    | ".rust-nurse-cache"
                    | "temp"
                    | "tests"
                    | "fixtures"
                    | "mocks"
                    | "testdata"
            ) {
                continue;
            }
            collect_env_files(workspace_root, &path, out);
        } else if path.is_file() {
            let lower = name.to_ascii_lowercase();
            if (lower == ".env" || lower.starts_with(".env."))
                && !lower.contains("example")
                && !lower.contains("sample")
                && !lower.contains("template")
            {
                let rel = path
                    .strip_prefix(workspace_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, path));
            }
        }
    }
}

fn is_placeholder_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("dummy")
        || lower.contains("redact")
        || lower.contains("not_a_secret")
        || lower.contains("not-a-secret")
        || lower.starts_with('<')
        || lower.starts_with("${")
        || lower.starts_with("{{")
        || lower.starts_with("test_")
        || lower.starts_with("sample_")
        || lower.starts_with("mock_")
        || lower.starts_with("fake_")
        || lower.starts_with("dev_")
        || lower == "localhost"
        || lower == "127.0.0.1"
        || lower.chars().all(|c| c == 'x' || c == '*')
}

pub fn scan_config_and_key_files(workspace_root: &Path) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut files = Vec::new();
    collect_secret_candidate_files(workspace_root, workspace_root, &mut files);

    for (rel_path, full_path) in files {
        let Ok(content) = fs::read_to_string(&full_path) else {
            continue;
        };
        let is_pem = rel_path.ends_with(".pem");

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            for (name, regex) in SECRET_PATTERNS
                .iter()
                .filter(|(n, _)| *n != "Hardcoded Credential Assignment")
            {
                if let Some(m) = regex.find(line) {
                    if is_placeholder_secret(m.as_str()) {
                        continue;
                    }
                    diagnostics.push(Diagnostic {
                        file_path: rel_path.clone(),
                        plugin: APP_NAME.to_string(),
                        rule: "no-hardcoded-secrets".to_string(),
                        severity: Severity::Error,
                        category: Category::Security,
                        tier: Tier::P0,
                        title: Some(format!("Secret in {rel_path}: {name}")),
                        message: format!("Potential {name} found in `{rel_path}`."),
                        help: "Remove secrets and private keys from config files and use a secret manager.".to_string(),
                        line: idx + 1,
                        column: m.start() + 1,
                        end_line: Some(idx + 1),
                        end_column: Some(m.end() + 1),
                        file_context: None,
                        code_snippet: None,
                    });
                }
            }

            if !is_pem {
                if let Some(caps) = CONFIG_SECRET_KV_REGEX.captures(line) {
                    if let (Some(key), Some(val)) = (caps.get(1), caps.get(2)) {
                        if !is_placeholder_secret(val.as_str()) {
                            diagnostics.push(Diagnostic {
                                file_path: rel_path.clone(),
                                plugin: APP_NAME.to_string(),
                                rule: "no-hardcoded-secrets".to_string(),
                                severity: Severity::Error,
                                category: Category::Security,
                                tier: Tier::P0,
                                title: Some(format!("Credential in {rel_path}")),
                                message: format!(
                                    "Hardcoded credential `{}` found in `{rel_path}`.",
                                    key.as_str()
                                ),
                                help: "Move credentials out of committed config files into environment variables or a secret manager.".to_string(),
                                line: idx + 1,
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
    }

    diagnostics
}

fn collect_secret_candidate_files(
    workspace_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                "target"
                    | ".git"
                    | "node_modules"
                    | "vendor"
                    | ".rust-nurse-cache"
                    | "temp"
                    | "tests"
                    | "fixtures"
                    | "mocks"
                    | "testdata"
            ) {
                continue;
            }
            collect_secret_candidate_files(workspace_root, &path, out);
        } else if path.is_file() {
            let lower_name = name.to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "Cargo.lock" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock"
            ) || lower_name.contains(".example.")
                || lower_name.contains(".sample.")
                || lower_name.contains(".template.")
            {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());
            if matches!(
                ext.as_deref(),
                Some("toml" | "yaml" | "yml" | "json" | "pem")
            ) {
                let rel = path
                    .strip_prefix(workspace_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, path));
            }
        }
    }
}
