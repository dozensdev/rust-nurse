pub mod brand;
pub mod cache;
pub mod config;
pub mod error;
pub mod git;
pub mod nesting;
pub mod pipeline;
pub mod project;
pub mod report;
pub mod sarif;
pub mod score;
pub mod types;

pub use config::{
    LoadedConfig, NurseConfig, RuleSeveritySetting, load_config, update_category_config,
    update_rule_severity_config,
};
pub use error::{NurseError, Result};
pub use nesting::{MAX_PARSE_NESTING_DEPTH, exceeds_parse_nesting_depth, raw_bracket_depth};
pub use pipeline::DiagnosticPipeline;
pub use project::{
    classify_file_context, discover_project, list_rust_source_files, normalize_path,
};
pub use report::build_json_report;
pub use sarif::{SarifReport, build_sarif_report, filter_new_against_baseline};
pub use score::{LocalScoreEngine, ScoreEngine, compute_potential_score, score_label};
pub use types::*;
