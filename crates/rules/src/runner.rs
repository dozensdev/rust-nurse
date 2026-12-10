use crate::ast_visitor::{AstScanContext, run_ast_rules};
use crate::registry::ruleset_hash;
use crate::security_scan::{scan_config_and_key_files, scan_env_files, scan_secrets_in_source};
use rayon::prelude::*;
use rust_nurse_core::brand::APP_NAME;
use rust_nurse_core::cache::{FileLintCache, hash_bytes};
use rust_nurse_core::{Category, Diagnostic, NurseConfig, ProjectInfo, Severity, Tier};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub fn scan_files(
    project: &ProjectInfo,
    config: &NurseConfig,
    files: &[PathBuf],
    use_cache: bool,
) -> Vec<Diagnostic> {
    let hash = ruleset_hash(project);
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

            let Ok(content) = fs::read_to_string(file_path) else {
                return Vec::new();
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

            match syn::parse_file(&content) {
                Ok(parsed) => {
                    let ctx = AstScanContext::from_project(
                        &rel_path,
                        &lines,
                        project,
                        config,
                        is_lib_crate,
                    );
                    file_diags.extend(run_ast_rules(&ctx, &parsed));
                }
                Err(err) => {
                    let sp = err.span().start();
                    file_diags.push(Diagnostic {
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
                    });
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

    diagnostics.extend(scan_env_files(&project.workspace_root));
    diagnostics.extend(scan_config_and_key_files(&project.workspace_root));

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
