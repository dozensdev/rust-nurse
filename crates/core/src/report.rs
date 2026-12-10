use crate::types::{
    Diagnostic, JsonReportDiagnosticV3, JsonReportDiffInfo, JsonReportMode, JsonReportSummary,
    JsonReportV3, ProjectInfo, ScoreResult, Severity, SuppressedRuleCount,
};
use std::collections::HashSet;

pub fn build_json_report(
    tool_version: &str,
    mode: JsonReportMode,
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: Option<&ScoreResult>,
    diff: Option<JsonReportDiffInfo>,
    suppressed: Vec<SuppressedRuleCount>,
) -> JsonReportV3 {
    let error_count = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let affected_files: HashSet<&str> = diagnostics.iter().map(|d| d.file_path.as_str()).collect();

    JsonReportV3 {
        schema_version: 3,
        tool_version: tool_version.to_string(),
        mode,
        project_name: project.name.clone(),
        capabilities: project.capabilities.iter().cloned().collect(),
        source_file_count: project.source_file_count,
        summary: JsonReportSummary {
            error_count,
            warning_count,
            affected_file_count: affected_files.len(),
            total_diagnostic_count: diagnostics.len(),
            score: score.map(|s| s.score),
            score_label: score.map(|s| s.label.clone()),
        },
        diff,
        diagnostics: diagnostics
            .iter()
            .map(JsonReportDiagnosticV3::from)
            .collect(),
        suppressed,
    }
}
