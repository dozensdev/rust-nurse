use rust_nurse_core::{
    Category, Diagnostic, DiagnosticPipeline, JsonReportMode, LocalScoreEngine, NurseConfig,
    ProjectInfo, RuleSeveritySetting, ScoreEngine, Severity, Tier, build_json_report,
    build_sarif_report, filter_new_against_baseline,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn make_diag(rule: &str, severity: Severity, category: Category, file_path: &str) -> Diagnostic {
    Diagnostic {
        file_path: file_path.to_string(),
        plugin: "rust-doctor".to_string(),
        rule: rule.to_string(),
        severity,
        category,
        tier: Tier::P1,
        title: None,
        message: format!("triggered {rule}"),
        help: "fix it".to_string(),
        line: 10,
        column: 5,
        end_line: None,
        end_column: None,
        file_context: None,
        code_snippet: None,
    }
}

#[test]
fn pipeline_auto_suppresses_test_noise_in_tests_dir() {
    let mut pipeline = DiagnosticPipeline::new(Path::new("."), NurseConfig::default(), true, false);
    let diags = vec![
        make_diag(
            "no-unwrap-in-prod",
            Severity::Warning,
            Category::Correctness,
            "tests/it.rs",
        ),
        make_diag(
            "no-unwrap-in-prod",
            Severity::Warning,
            Category::Correctness,
            "src/lib.rs",
        ),
    ];
    let out = pipeline.process(diags);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].file_path, "src/lib.rs");
}

#[test]
fn pipeline_applies_severity_overrides_and_no_warnings() {
    let mut cfg = NurseConfig::default();
    cfg.rules
        .insert("no-dbg-macro".to_string(), RuleSeveritySetting::Error);

    let mut pipeline = DiagnosticPipeline::new(Path::new("."), cfg, false, false);
    let diags = vec![
        make_diag(
            "no-dbg-macro",
            Severity::Warning,
            Category::Correctness,
            "src/lib.rs",
        ),
        make_diag(
            "no-unwrap-in-prod",
            Severity::Warning,
            Category::Correctness,
            "src/lib.rs",
        ),
    ];
    let out = pipeline.process(diags);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].rule, "no-dbg-macro");
    assert_eq!(out[0].severity, Severity::Error);
}

#[test]
fn local_score_engine_computes_healthy_and_penalized_scores() {
    let engine = LocalScoreEngine;
    let clean = engine.compute(&[], 20);
    assert_eq!(clean.score, 100);
    assert_eq!(clean.label, "Healthy");

    let many_errors: Vec<Diagnostic> = (0..15)
        .map(|i| {
            let mut d = make_diag(
                "no-hardcoded-secrets",
                Severity::Error,
                Category::Security,
                "src/lib.rs",
            );
            d.tier = Tier::P0;
            d.line = i + 1;
            d
        })
        .collect();
    let bad = engine.compute(&many_errors, 10);
    assert!(bad.score < 85);
}

#[test]
fn sarif_and_baseline_filtering_work() {
    let d1 = make_diag(
        "no-unwrap-in-prod",
        Severity::Warning,
        Category::Correctness,
        "src/lib.rs",
    );
    let mut d2 = make_diag(
        "no-hardcoded-secrets",
        Severity::Error,
        Category::Security,
        "src/lib.rs",
    );
    d2.line = 25;

    let sarif = build_sarif_report("0.1.0", &[d1.clone(), d2.clone()]);
    assert_eq!(sarif.version, "2.1.0");
    assert_eq!(sarif.runs[0].results.len(), 2);

    let project = ProjectInfo {
        root_dir: PathBuf::from("."),
        workspace_root: PathBuf::from("."),
        name: "demo".to_string(),
        is_workspace: false,
        rust_edition: "2024".to_string(),
        crates: vec![],
        capabilities: BTreeSet::new(),
        source_file_count: 1,
        has_cargo_lock: true,
    };
    let baseline = build_json_report(
        "0.1.0",
        JsonReportMode::Full,
        &project,
        std::slice::from_ref(&d1),
        None,
        None,
        vec![],
    );
    let (new_only, suppressed) = filter_new_against_baseline(vec![d1, d2], &baseline);
    assert_eq!(suppressed, 1);
    assert_eq!(new_only.len(), 1);
    assert_eq!(new_only[0].rule, "no-hardcoded-secrets");
}
