use crate::brand::{APP_NAME, APP_URL};
use crate::types::{Diagnostic, JsonReportV3, Severity};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReport {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<SarifRun>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: &'static str,
    pub version: String,
    pub information_uri: &'static str,
    pub rules: Vec<SarifRuleDescriptor>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRuleDescriptor {
    pub id: String,
    pub short_description: SarifMessage,
    pub help: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub level: &'static str,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    pub partial_fingerprints: BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    pub start_line: usize,
    pub start_column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
}

pub fn build_sarif_report(tool_version: &str, diagnostics: &[Diagnostic]) -> SarifReport {
    let mut seen_rules = HashSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::with_capacity(diagnostics.len());

    for diag in diagnostics {
        let rule_id = diag.full_rule_id();
        if seen_rules.insert(rule_id.clone()) {
            rules.push(SarifRuleDescriptor {
                id: rule_id.clone(),
                short_description: SarifMessage {
                    text: diag
                        .title
                        .clone()
                        .unwrap_or_else(|| diag.rule.clone()),
                },
                help: SarifMessage {
                    text: diag.help.clone(),
                },
            });
        }

        let mut fingerprints = BTreeMap::new();
        fingerprints.insert("primaryLocationLineHash".to_string(), diag.identity());

        results.push(SarifResult {
            rule_id,
            level: match diag.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            },
            message: SarifMessage {
                text: diag.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: diag.file_path.replace('\\', "/"),
                    },
                    region: SarifRegion {
                        start_line: diag.line.max(1),
                        start_column: diag.column.max(1),
                        end_line: diag.end_line.map(|l| l.max(1)),
                        end_column: diag.end_column.map(|c| c.max(1)),
                    },
                },
            }],
            partial_fingerprints: fingerprints,
        });
    }

    SarifReport {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: APP_NAME,
                    version: tool_version.to_string(),
                    information_uri: APP_URL,
                    rules,
                },
            },
            results,
        }],
    }
}

/// Filters `current` diagnostics to only those not present in a previous `JsonReportV3` baseline.
pub fn filter_new_against_baseline(
    current: Vec<Diagnostic>,
    baseline: &JsonReportV3,
) -> (Vec<Diagnostic>, usize) {
    let baseline_ids: HashSet<&str> = baseline
        .diagnostics
        .iter()
        .map(|d| d.id.as_str())
        .collect();

    let total_before = current.len();
    let new_only: Vec<Diagnostic> = current
        .into_iter()
        .filter(|d| !baseline_ids.contains(d.identity().as_str()))
        .collect();
    let suppressed_by_baseline = total_before.saturating_sub(new_only.len());
    (new_only, suppressed_by_baseline)
}
