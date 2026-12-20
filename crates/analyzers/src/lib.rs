pub mod clippy;
pub mod duplicates;
pub mod env_checks;
pub mod module_graph;
pub mod supply_chain;
pub mod unused_deps;

use rust_nurse_core::{Diagnostic, NurseConfig, ProjectInfo};
use std::path::PathBuf;

pub struct ScanOptions {
    pub files: Vec<PathBuf>,
    pub run_clippy: bool,
    pub offline: bool,
    pub use_cache: bool,
    pub is_diff_mode: bool,
    /// True when the user explicitly selected individual `.rs` files. Project-level
    /// analyzers (env secrets, supply chain, unused deps, module graph) then stay
    /// out of the way: scanning `src/lib.rs` should not report about the
    /// workspace's `.env` files or its whole dependency tree.
    pub explicit_file_selection: bool,
    /// Workspace-relative directories the scan is restricted to (forward-slash
    /// paths; empty = whole workspace). Diagnostics from workspace-level passes
    /// (env secrets, supply chain, clippy, ...) outside these roots are dropped
    /// so that scanning one crate never reports another crate's files.
    pub scope_roots: Vec<String>,
}

/// True when `rel_path` (workspace-relative, forward slashes) falls under one
/// of the scope roots. An empty root list means unrestricted.
fn in_scope(rel_path: &str, scope_roots: &[String]) -> bool {
    if scope_roots.is_empty() {
        return true;
    }
    scope_roots.iter().any(|root| {
        rel_path == root
            || rel_path.starts_with(&format!("{root}/"))
            || rel_path.starts_with(&format!("{root}\\\\"))
    })
}

/// Runs all enabled analyzers in parallel and returns diagnostics in deterministic phase order:
/// env_checks -> supply_chain -> ast_and_security_rules -> clippy.
pub fn run_all_analyzers(
    project: &ProjectInfo,
    config: &NurseConfig,
    opts: &ScanOptions,
) -> Vec<Diagnostic> {
    let project_level_passes = !opts.is_diff_mode && !opts.explicit_file_selection;
    let env_diags = if project_level_passes {
        env_checks::run_env_checks(project)
    } else {
        Vec::new()
    };

    let (supply_diags, (unused_diags, (mod_diags, (dup_diags, (ast_diags, clippy_diags))))) =
        rayon::join(
            || {
                if project_level_passes {
                    supply_chain::run_supply_chain_checks(project, opts.offline)
                } else {
                    Vec::new()
                }
            },
            || {
                rayon::join(
                    || {
                        if project_level_passes {
                            unused_deps::check_unused_dependencies(project)
                        } else {
                            Vec::new()
                        }
                    },
                    || {
                        rayon::join(
                            || {
                                if project_level_passes {
                                    module_graph::analyze_module_graph(project)
                                } else {
                                    Vec::new()
                                }
                            },
                            || {
                                rayon::join(
                                    || {
                                        if opts.is_diff_mode {
                                            Vec::new()
                                        } else {
                                            duplicates::find_duplicate_functions(
                                                project,
                                                &opts.files,
                                            )
                                        }
                                    },
                                    || {
                                        rayon::join(
                                            || {
                                                rust_nurse_rules::scan_files(
                                                    project,
                                                    config,
                                                    &opts.files,
                                                    opts.use_cache,
                                                    !opts.explicit_file_selection
                                                        && opts.scope_roots.is_empty(),
                                                )
                                            },
                                            || {
                                                if opts.run_clippy {
                                                    clippy::run_clippy(project)
                                                } else {
                                                    Vec::new()
                                                }
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        );

    let mut all = Vec::with_capacity(
        env_diags.len()
            + supply_diags.len()
            + unused_diags.len()
            + mod_diags.len()
            + dup_diags.len()
            + ast_diags.len()
            + clippy_diags.len(),
    );
    all.extend(env_diags);
    all.extend(supply_diags);
    all.extend(unused_diags);
    all.extend(mod_diags);
    all.extend(dup_diags);
    all.extend(ast_diags);
    all.extend(clippy_diags);
    // Workspace-level passes (env secrets, supply chain, clippy) cover the
    // whole workspace by design; when the user scoped the run to specific
    // crates/directories, findings outside that scope must not leak in.
    if !opts.scope_roots.is_empty() {
        all.retain(|d| {
            let normalized = d.file_path.replace('\\', "/");
            in_scope(&normalized, &opts.scope_roots)
        });
    }
    all
}
