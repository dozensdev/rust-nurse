pub mod clippy;
pub mod duplicates;
pub mod env_checks;
pub mod module_graph;
pub mod supply_chain;
pub mod unused_deps;

use rust_nurse_core::{Diagnostic, ProjectInfo, NurseConfig};
use std::path::PathBuf;

pub struct ScanOptions {
    pub files: Vec<PathBuf>,
    pub run_clippy: bool,
    pub offline: bool,
    pub use_cache: bool,
    pub is_diff_mode: bool,
}

/// Runs all enabled analyzers in parallel and returns diagnostics in deterministic phase order:
/// env_checks -> supply_chain -> ast_and_security_rules -> clippy.
pub fn run_all_analyzers(
    project: &ProjectInfo,
    config: &NurseConfig,
    opts: &ScanOptions,
) -> Vec<Diagnostic> {
    let env_diags = if opts.is_diff_mode {
        Vec::new()
    } else {
        env_checks::run_env_checks(project)
    };

    let (supply_diags, (unused_diags, (mod_diags, (dup_diags, (ast_diags, clippy_diags))))) =
        rayon::join(
            || {
                if opts.is_diff_mode {
                    Vec::new()
                } else {
                    supply_chain::run_supply_chain_checks(project, opts.offline)
                }
            },
            || {
                rayon::join(
                    || {
                        if opts.is_diff_mode {
                            Vec::new()
                        } else {
                            unused_deps::check_unused_dependencies(project)
                        }
                    },
                    || {
                        rayon::join(
                            || {
                                if opts.is_diff_mode {
                                    Vec::new()
                                } else {
                                    module_graph::analyze_module_graph(project)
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
    all
}
