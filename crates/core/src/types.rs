use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Category {
    Security,
    Performance,
    Correctness,
    Async,
    Architecture,
    Maintainability,
    Unsafe,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Security => "Security",
            Category::Performance => "Performance",
            Category::Correctness => "Correctness",
            Category::Async => "Async",
            Category::Architecture => "Architecture",
            Category::Maintainability => "Maintainability",
            Category::Unsafe => "Unsafe",
        }
    }

    pub fn impact(&self) -> &'static str {
        match self {
            Category::Security => {
                "An attacker can read sensitive data, bypass auth, or execute unintended code."
            }
            Category::Unsafe => {
                "Undefined behavior can corrupt memory, crash the process, or create security vulnerabilities."
            }
            Category::Async => {
                "Blocking or lock contention stalls executor threads, causing latency spikes or deadlocks."
            }
            Category::Correctness => {
                "Production requests can panic, drop errors silently, or produce corrupted results."
            }
            Category::Performance => {
                "Extra allocations or repeated work increase CPU usage, memory pressure, and latency."
            }
            Category::Architecture => {
                "Misconfigured builds or dependency drift make releases less reproducible and harder to ship."
            }
            Category::Maintainability => {
                "Complex or duplicated code slows down reviews and increases regression risk."
            }
        }
    }

    pub fn from_str_insensitive(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "security" => Some(Self::Security),
            "performance" => Some(Self::Performance),
            "correctness" | "bugs" => Some(Self::Correctness),
            "async" | "concurrency" => Some(Self::Async),
            "architecture" => Some(Self::Architecture),
            "maintainability" => Some(Self::Maintainability),
            "unsafe" => Some(Self::Unsafe),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    P0,
    P1,
    P2,
    P3,
}

impl Tier {
    pub fn weight(&self) -> f64 {
        match self {
            Tier::P0 => 4.0,
            Tier::P1 => 2.5,
            Tier::P2 => 1.25,
            Tier::P3 => 0.5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileContext {
    Test,
    Bench,
    Example,
    BuildScript,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub file_path: String,
    pub plugin: String,
    pub rule: String,
    pub severity: Severity,
    pub category: Category,
    pub tier: Tier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub message: String,
    pub help: String,
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_context: Option<FileContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_snippet: Option<String>,
}

impl Diagnostic {
    pub fn identity(&self) -> String {
        build_diagnostic_identity(
            &self.file_path,
            self.line,
            self.column,
            &self.plugin,
            &self.rule,
            self.severity,
            &self.message,
        )
    }

    pub fn full_rule_id(&self) -> String {
        format!("{}/{}", self.plugin, self.rule)
    }
}

/// Deterministic SHA-256 identity string matching react-doctor's `buildDiagnosticIdentity`.
pub fn build_diagnostic_identity(
    file_path: &str,
    line: usize,
    column: usize,
    plugin: &str,
    rule: &str,
    severity: Severity,
    message: &str,
) -> String {
    let mut hasher = Sha256::new();
    let payload = serde_json::json!([severity.as_str(), message]).to_string();
    hasher.update(payload.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("{file_path}::{line}:{column}::{plugin}/{rule}::{digest}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMetadata {
    pub id: String,
    pub plugin: String,
    pub title: String,
    pub category: Category,
    pub default_severity: Severity,
    pub tier: Tier,
    pub description: String,
    pub help: String,
    pub recommendation: String,
    pub requires: Vec<String>,
    pub default_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrateInfo {
    pub name: String,
    pub version: String,
    pub edition: String,
    pub manifest_path: PathBuf,
    pub root_dir: PathBuf,
    pub is_lib: bool,
    pub is_bin: bool,
    pub dependencies: Vec<String>,
    pub dev_dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectInfo {
    pub root_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub name: String,
    pub is_workspace: bool,
    pub rust_edition: String,
    pub crates: Vec<CrateInfo>,
    pub capabilities: BTreeSet<String>,
    pub source_file_count: usize,
    pub has_cargo_lock: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanScope {
    Full,
    Changed,
    Lines,
    Staged,
    Files,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockingLevel {
    Error,
    Warning,
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleScoreInfo {
    pub tier: Tier,
    pub count: usize,
    pub deduction: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreResult {
    pub score: u32,
    pub label: String,
    pub rules: BTreeMap<String, RuleScoreInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuppressedRuleCount {
    pub rule: String,
    pub count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonReportMode {
    Full,
    Diff,
    Staged,
    Baseline,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonReportSummary {
    pub error_count: usize,
    pub warning_count: usize,
    pub affected_file_count: usize,
    pub total_diagnostic_count: usize,
    pub score: Option<u32>,
    pub score_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonReportDiffInfo {
    pub base_branch: String,
    pub current_branch: Option<String>,
    pub changed_file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonReportDiagnosticV3 {
    pub id: String,
    pub normalized_file_path: String,
    pub file_path: String,
    pub plugin: String,
    pub rule: String,
    pub severity: Severity,
    pub category: Category,
    pub tier: Tier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub message: String,
    pub help: String,
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_context: Option<FileContext>,
}

impl From<&Diagnostic> for JsonReportDiagnosticV3 {
    fn from(d: &Diagnostic) -> Self {
        Self {
            id: d.identity(),
            normalized_file_path: d.file_path.replace('\\', "/"),
            file_path: d.file_path.clone(),
            plugin: d.plugin.clone(),
            rule: d.rule.clone(),
            severity: d.severity,
            category: d.category,
            tier: d.tier,
            title: d.title.clone(),
            message: d.message.clone(),
            help: d.help.clone(),
            line: d.line,
            column: d.column,
            end_line: d.end_line,
            end_column: d.end_column,
            file_context: d.file_context,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonReportV3 {
    pub schema_version: u32,
    pub tool_version: String,
    pub mode: JsonReportMode,
    pub project_name: String,
    pub capabilities: Vec<String>,
    pub source_file_count: usize,
    pub summary: JsonReportSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<JsonReportDiffInfo>,
    pub diagnostics: Vec<JsonReportDiagnosticV3>,
    pub suppressed: Vec<SuppressedRuleCount>,
}
