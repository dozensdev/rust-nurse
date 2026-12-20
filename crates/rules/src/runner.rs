use crate::ast_visitor::{AstScanContext, run_ast_rules};
use crate::registry::ruleset_hash;
use crate::security_scan::{scan_config_and_key_files, scan_env_files, scan_secrets_in_source};
use rayon::prelude::*;
use rust_nurse_core::brand::APP_NAME;
use rust_nurse_core::cache::{FileLintCache, hash_bytes};
use rust_nurse_core::{Category, Diagnostic, NurseConfig, ProjectInfo, Severity, Tier};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rust_nurse_core::nesting::{MAX_PARSE_NESTING_DEPTH, exceeds_parse_nesting_depth};

fn unreadable_or_skipped_diagnostic(rel_path: &str, message: String) -> Diagnostic {
    Diagnostic {
        file_path: rel_path.to_string(),
        plugin: APP_NAME.to_string(),
        rule: "syntax-error".to_string(),
        severity: Severity::Error,
        category: Category::Correctness,
        tier: Tier::P0,
        title: Some("Rust source file could not be analyzed".to_string()),
        message,
        help: "Fix the file so it can be analyzed and re-run `rust-nurse`.".to_string(),
        line: 1,
        column: 1,
        end_line: None,
        end_column: None,
        file_context: None,
        code_snippet: None,
    }
}

pub fn scan_files(
    project: &ProjectInfo,
    config: &NurseConfig,
    files: &[PathBuf],
    use_cache: bool,
    include_workspace_secrets: bool,
) -> Vec<Diagnostic> {
    // The per-file cache key must include every scan-time input that changes
    // results. Rule enable/disable and severity overrides are applied after
    // the cache, but the numeric thresholds below affect which diagnostics are
    // produced during the scan, so they must participate in the key.
    let hash = format!(
        "{}|{:?}|{:?}|{:?}",
        ruleset_hash(project),
        config.max_function_lines,
        config.max_function_args,
        config.max_nesting_depth
    );
    let cache = Mutex::new(if use_cache {
        Some(FileLintCache::load(&project.workspace_root, &hash))
    } else {
        None
    });

    let mut diagnostics: Vec<Diagnostic> = files
        .par_iter()
        .flat_map(|file_path| {
            let rel_path = file_path
                .strip_prefix(&project.workspace_root)
                .unwrap_or(file_path)
                .to_string_lossy()
                .replace('\\', "/");

            let content = match fs::read_to_string(file_path) {
                Ok(c) => c,
                Err(_) => {
                    // A file that exists but cannot be read as UTF-8 must not
                    // be silently skipped: that would hide real issues.
                    return vec![unreadable_or_skipped_diagnostic(
                        &rel_path,
                        "File could not be read as UTF-8; skipped from analysis.".to_string(),
                    )];
                }
            };

            let content_hash = hash_bytes(content.as_bytes());
            if let Ok(guard) = cache.lock() {
                if let Some(ref c) = *guard {
                    if let Some(cached) = c.get(&rel_path, &content_hash) {
                        return cached.to_vec();
                    }
                }
            }

            let is_lib_crate = is_file_in_lib_crate(file_path, project);
            let lines: Vec<String> = content.lines().map(String::from).collect();
            let mut file_diags = scan_secrets_in_source(&rel_path, &content);

            if exceeds_parse_nesting_depth(&content) {
                file_diags.push(unreadable_or_skipped_diagnostic(
                    &rel_path,
                    format!(
                        "Nesting depth exceeds the analysis limit of {MAX_PARSE_NESTING_DEPTH}; AST analysis skipped for safety."
                    ),
                ));
                if let Ok(mut guard) = cache.lock() {
                    if let Some(ref mut c) = *guard {
                        c.insert(rel_path, content_hash, file_diags.clone());
                    }
                }
                return file_diags;
            }

            // Isolate unexpected panics per file so one bad file cannot take
            // down the whole scan.
            let analysis = catch_unwind(AssertUnwindSafe(|| {
                match syn::parse_file(&content) {
                    Ok(parsed) => {
                        let ctx = AstScanContext::from_project(
                            &rel_path,
                            &lines,
                            project,
                            config,
                            is_lib_crate,
                        );
                        Some(run_ast_rules(&ctx, &parsed))
                    }
                    Err(err) => {
                        let sp = err.span().start();
                        let diag = Diagnostic {
                            file_path: rel_path.clone(),
                            plugin: APP_NAME.to_string(),
                            rule: "syntax-error".to_string(),
                            severity: Severity::Error,
                            category: Category::Correctness,
                            tier: Tier::P0,
                            title: Some("Rust source file failed to parse".to_string()),
                            message: format!("Syntax error prevented AST analysis: {err}"),
                            help: "Fix the Rust syntax error and re-run `rust-nurse`.".to_string(),
                            line: sp.line.max(1),
                            column: sp.column + 1,
                            end_line: None,
                            end_column: None,
                            file_context: None,
                            code_snippet: lines
                                .get(sp.line.saturating_sub(1))
                                .map(|s| s.trim().to_string()),
                        };
                        Some(vec![diag])
                    }
                }
            }));

            match analysis {
                Ok(Some(ast_diags)) => file_diags.extend(ast_diags),
                Ok(None) => {}
                Err(_) => {
                    file_diags.push(unreadable_or_skipped_diagnostic(
                        &rel_path,
                        "Internal analysis error while processing this file; AST analysis skipped."
                            .to_string(),
                    ));
                }
            }

            if let Ok(mut guard) = cache.lock() {
                if let Some(ref mut c) = *guard {
                    c.insert(rel_path, content_hash, file_diags.clone());
                }
            }

            file_diags
        })
        .collect();

    // Workspace-wide secret scans (`.env`, config/key files) only make sense
    // when the scan covers the project; explicit single-file selections should
    // not report about files the user never asked about.
    if include_workspace_secrets {
        diagnostics.extend(scan_env_files(&project.workspace_root));
        diagnostics.extend(scan_config_and_key_files(&project.workspace_root));
    }

    if let Ok(guard) = cache.lock() {
        if let Some(ref c) = *guard {
            c.save();
        }
    }

    diagnostics
}

fn is_file_in_lib_crate(file_path: &Path, project: &ProjectInfo) -> bool {
    let norm = file_path.to_string_lossy().replace('\\', "/");
    let is_bin_entry =
        norm.ends_with("/src/main.rs") || norm.ends_with("/main.rs") || norm.contains("/src/bin/");

    for krate in &project.crates {
        if file_path.starts_with(&krate.root_dir) {
            if krate.is_lib && krate.is_bin {
                return !is_bin_entry;
            }
            return krate.is_lib;
        }
    }
    project.capabilities.contains("lib") && !is_bin_entry
}
