use rust_nurse_analyzers::module_graph::analyze_module_graph;
use rust_nurse_analyzers::{ScanOptions, run_all_analyzers};
use rust_nurse_core::{
    LocalScoreEngine, NurseConfig, ScoreEngine, discover_project, list_rust_source_files,
};
use std::fs;
use std::path::Path;
use std::time::Instant;

#[test]
fn detects_orphan_files_module_cycles_and_unused_pub_in_bin() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "sample_bin"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/main.rs"),
        r#"
mod alpha;
mod beta;
fn main() {
    alpha::hello();
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/alpha.rs"),
        r#"
use crate::beta;
pub fn hello() { beta::ping(); }
pub fn dead_helper() {}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/beta.rs"),
        r#"
use crate::alpha;
pub fn ping() { let _ = alpha::hello; }
"#,
    )
    .unwrap();
    fs::write(root.join("src/orphan.rs"), "pub fn never_used() {}\n").unwrap();

    let project = discover_project(root).unwrap();
    let diags = analyze_module_graph(&project);
    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();

    assert!(rules.contains(&"unused-module-file"), "got {rules:?}");
    assert!(
        rules.contains(&"circular-module-dependency"),
        "got {rules:?}"
    );
    assert!(rules.contains(&"unused-pub-item"), "got {rules:?}");
}

#[test]
fn corpus_eval_on_self_workspace_is_fast_and_consistent() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    let start = Instant::now();
    let project = discover_project(workspace_root).unwrap();
    let files = list_rust_source_files(&project.root_dir);
    let config = NurseConfig::default();

    let diags = run_all_analyzers(
        &project,
        &config,
        &ScanOptions {
            files,
            run_clippy: false,
            offline: true,
            use_cache: false,
            is_diff_mode: false,
            explicit_file_selection: false,
            scope_roots: Vec::new(),
        },
    );
    let score = LocalScoreEngine.compute(&diags, project.source_file_count);
    let elapsed_ms = start.elapsed().as_millis();

    assert!(
        score.score >= 70,
        "unexpectedly low self-score: {}",
        score.score
    );
    assert!(elapsed_ms < 10_000, "corpus eval too slow: {elapsed_ms}ms");
}
