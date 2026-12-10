use crate::types::{Diagnostic, RuleScoreInfo, ScoreResult, Severity, Tier};
use std::collections::BTreeMap;

/// Abstraction so local deterministic scoring can be swapped or augmented
/// with a remote scoring service in the future.
pub trait ScoreEngine {
    fn compute(&self, diagnostics: &[Diagnostic], source_file_count: usize) -> ScoreResult;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LocalScoreEngine;

impl ScoreEngine for LocalScoreEngine {
    fn compute(&self, diagnostics: &[Diagnostic], source_file_count: usize) -> ScoreResult {
        let mut rule_groups: BTreeMap<String, (Tier, usize, f64)> = BTreeMap::new();

        for diag in diagnostics {
            let severity_multiplier = match diag.severity {
                Severity::Error => 1.5,
                Severity::Warning => 0.75,
            };
            let entry = rule_groups
                .entry(diag.full_rule_id())
                .or_insert((diag.tier, 0, 0.0));
            entry.1 += 1;
            // Diminishing returns per repeated occurrence of the same rule
            let occurrence_factor = 1.0 / (entry.1 as f64).sqrt();
            entry.2 += diag.tier.weight() * severity_multiplier * occurrence_factor;
        }

        // Normalize penalty by project scale (at least 10 files baseline so tiny crates don't get 0 immediately)
        let scale_normalizer = ((source_file_count.max(10) as f64) / 10.0).sqrt();
        let mut total_deduction = 0.0;
        let mut rules_out = BTreeMap::new();

        for (rule_id, (tier, count, raw_deduction)) in rule_groups {
            let normalized = (raw_deduction / scale_normalizer).min(25.0);
            total_deduction += normalized;
            rules_out.insert(
                rule_id,
                RuleScoreInfo {
                    tier,
                    count,
                    deduction: (normalized * 100.0).round() / 100.0,
                },
            );
        }

        let raw_score = (100.0 - total_deduction).clamp(0.0, 100.0).round() as u32;
        let label = score_label(raw_score).to_string();

        ScoreResult {
            score: raw_score,
            label,
            rules: rules_out,
        }
    }
}

pub fn score_label(score: u32) -> &'static str {
    match score {
        85..=100 => "Healthy",
        65..=84 => "Needs Attention",
        40..=64 => "Unhealthy",
        _ => "Critical",
    }
}

/// Estimates the score if all P0 and P1 priority issues are resolved.
pub fn compute_potential_score(diagnostics: &[Diagnostic], source_file_count: usize) -> u32 {
    let remaining: Vec<Diagnostic> = diagnostics
        .iter()
        .filter(|d| !matches!(d.tier, Tier::P0 | Tier::P1))
        .cloned()
        .collect();
    LocalScoreEngine
        .compute(&remaining, source_file_count)
        .score
}
