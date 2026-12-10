use rust_nurse_core::{Category, Diagnostic, ProjectInfo, Severity, Tier};
use std::fs;
use toml::Value;

pub fn run_env_checks(project: &ProjectInfo) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let has_bin = project.crates.iter().any(|c| c.is_bin);

    if has_bin {
        check_binary_workspace_health(project, &mut diagnostics);
    }

    for krate in &project.crates {
        check_crate_manifest(project, krate, &mut diagnostics);
    }

    diagnostics
}

fn check_binary_workspace_health(project: &ProjectInfo, diagnostics: &mut Vec<Diagnostic>) {
    if !project.has_cargo_lock {
        diagnostics.push(Diagnostic {
            file_path: "Cargo.toml".to_string(),
            plugin: rust_nurse_core::brand::APP_NAME.to_string(),
            rule: "missing-cargo-lock".to_string(),
            severity: Severity::Warning,
            category: Category::Architecture,
            tier: Tier::P2,
            title: Some("Missing Cargo.lock for binary project".to_string()),
            message: "Binary crate has no Cargo.lock; builds may not be reproducible.".to_string(),
            help: "Run `cargo generate-lockfile` and commit Cargo.lock for binary targets."
                .to_string(),
            line: 1,
            column: 1,
            end_line: None,
            end_column: None,
            file_context: None,
            code_snippet: None,
        });
    }

    let root_manifest = project.workspace_root.join("Cargo.toml");
    let Ok(raw) = fs::read_to_string(&root_manifest) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<Value>(&raw) else {
        return;
    };
    let release_profile = parsed.get("profile").and_then(|p| p.get("release"));
    let has_lto = release_profile.and_then(|r| r.get("lto")).is_some();
    let has_strip = release_profile.and_then(|r| r.get("strip")).is_some();
    if !has_lto && !has_strip {
        diagnostics.push(Diagnostic {
            file_path: "Cargo.toml".to_string(),
            plugin: rust_nurse_core::brand::APP_NAME.to_string(),
            rule: "missing-release-hardening".to_string(),
            severity: Severity::Warning,
            category: Category::Performance,
            tier: Tier::P3,
            title: Some("Release profile lacks lto/strip settings".to_string()),
            message:
                "Binary project has no `lto` or `strip` configured under `[profile.release]`."
                    .to_string(),
            help: "Add `[profile.release]` with `lto = \"thin\"` and `strip = true` for smaller, faster binaries.".to_string(),
            line: 1,
            column: 1,
            end_line: None,
            end_column: None,
            file_context: None,
            code_snippet: None,
        });
    }
}

fn check_crate_manifest(
    project: &ProjectInfo,
    krate: &rust_nurse_core::CrateInfo,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let rel_manifest = krate
        .manifest_path
        .strip_prefix(&project.workspace_root)
        .unwrap_or(&krate.manifest_path)
        .to_string_lossy()
        .replace('\\', "/");

    if let Ok(edition_num) = krate.edition.parse::<u32>() {
        if edition_num < 2021 {
            diagnostics.push(Diagnostic {
                file_path: rel_manifest.clone(),
                plugin: rust_nurse_core::brand::APP_NAME.to_string(),
                rule: "outdated-rust-edition".to_string(),
                severity: Severity::Warning,
                category: Category::Maintainability,
                tier: Tier::P3,
                title: Some("Outdated Rust edition".to_string()),
                message: format!(
                    "Crate `{}` uses Rust edition {} (2021 or 2024 recommended).",
                    krate.name, krate.edition
                ),
                help: "Update `edition = \"2024\"` (or `\"2021\"`) and run `cargo fix --edition`."
                    .to_string(),
                line: 1,
                column: 1,
                end_line: None,
                end_column: None,
                file_context: None,
                code_snippet: None,
            });
        }
    }

    let Ok(raw) = fs::read_to_string(&krate.manifest_path) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<Value>(&raw) else {
        return;
    };

    let is_pure_lib = krate.is_lib && !krate.is_bin;
    let is_publishable = is_pure_lib
        && parsed
            .get("package")
            .and_then(|p| p.get("publish"))
            .and_then(|v| v.as_bool())
            != Some(false);

    if is_pure_lib {
        check_lib_package_fields(krate, &parsed, &rel_manifest, diagnostics);
    }
    if is_publishable {
        check_publishable_path_deps(krate, &parsed, &rel_manifest, diagnostics);
    }

    check_deps_table(&parsed, "dependencies", &rel_manifest, diagnostics);
    check_deps_table(&parsed, "dev-dependencies", &rel_manifest, diagnostics);
}

fn check_lib_package_fields(
    krate: &rust_nurse_core::CrateInfo,
    parsed: &Value,
    rel_manifest: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let pkg_tbl = parsed.get("package");
    if pkg_tbl.and_then(|p| p.get("rust-version")).is_none() {
        diagnostics.push(Diagnostic {
            file_path: rel_manifest.to_string(),
            plugin: rust_nurse_core::brand::APP_NAME.to_string(),
            rule: "missing-rust-version-msrv".to_string(),
            severity: Severity::Warning,
            category: Category::Architecture,
            tier: Tier::P3,
            title: Some("Library Cargo.toml should declare rust-version (MSRV)".to_string()),
            message: format!(
                "Library crate `{}` does not specify `package.rust-version` (MSRV).",
                krate.name
            ),
            help: "Add `rust-version = \"1.xx\"` under `[package]` in Cargo.toml.".to_string(),
            line: 1,
            column: 1,
            end_line: None,
            end_column: None,
            file_context: None,
            code_snippet: None,
        });
    }

    let has_license = pkg_tbl
        .map(|p| p.get("license").is_some() || p.get("license-file").is_some())
        .unwrap_or(false);
    if !has_license {
        diagnostics.push(Diagnostic {
            file_path: rel_manifest.to_string(),
            plugin: rust_nurse_core::brand::APP_NAME.to_string(),
            rule: "missing-package-license".to_string(),
            severity: Severity::Warning,
            category: Category::Architecture,
            tier: Tier::P3,
            title: Some("Library Cargo.toml should declare license or license-file".to_string()),
            message: format!(
                "Library crate `{}` does not declare `package.license` or `license-file`.",
                krate.name
            ),
            help: "Add `license = \"MIT OR Apache-2.0\"` under `[package]`.".to_string(),
            line: 1,
            column: 1,
            end_line: None,
            end_column: None,
            file_context: None,
            code_snippet: None,
        });
    }
}

fn check_publishable_path_deps(
    krate: &rust_nurse_core::CrateInfo,
    parsed: &Value,
    rel_manifest: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(deps_tbl) = parsed.get("dependencies").and_then(|v| v.as_table()) else {
        return;
    };
    for (dep_name, spec) in deps_tbl {
        if let Some(t) = spec.as_table() {
            if t.contains_key("path") && !t.contains_key("version") {
                diagnostics.push(Diagnostic {
                    file_path: rel_manifest.to_string(),
                    plugin: rust_nurse_core::brand::APP_NAME.to_string(),
                    rule: "path-dep-without-version".to_string(),
                    severity: Severity::Warning,
                    category: Category::Architecture,
                    tier: Tier::P2,
                    title: Some(
                        "Publishable library path dependency should also specify version"
                            .to_string(),
                    ),
                    message: format!(
                        "Path dependency `{dep_name}` in `{}` has no `version` field.",
                        krate.name
                    ),
                    help: "Add `version = \"...\"` alongside `path`, or set `publish = false`."
                        .to_string(),
                    line: 1,
                    column: 1,
                    end_line: None,
                    end_column: None,
                    file_context: None,
                    code_snippet: None,
                });
            }
        }
    }
}

fn check_deps_table(
    manifest: &Value,
    section: &str,
    rel_manifest: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(table) = manifest.get(section).and_then(|v| v.as_table()) else {
        return;
    };

    for (dep_name, spec) in table {
        let is_wildcard = spec.as_str() == Some("*")
            || spec
                .as_table()
                .and_then(|t| t.get("version"))
                .and_then(|v| v.as_str())
                == Some("*");

        if is_wildcard {
            diagnostics.push(Diagnostic {
                file_path: rel_manifest.to_string(),
                plugin: rust_nurse_core::brand::APP_NAME.to_string(),
                rule: "no-wildcard-dependency".to_string(),
                severity: Severity::Error,
                category: Category::Security,
                tier: Tier::P1,
                title: Some("Wildcard dependency version".to_string()),
                message: format!(
                    "Dependency `{dep_name}` in [{section}] uses wildcard version `\"*\"`."
                ),
                help: "Pin a specific semver requirement (e.g. `\"1.0\"`).".to_string(),
                line: 1,
                column: 1,
                end_line: None,
                end_column: None,
                file_context: None,
                code_snippet: None,
            });
        }

        if let Some(t) = spec.as_table() {
            if t.contains_key("git")
                && !t.contains_key("rev")
                && !t.contains_key("tag")
            {
                diagnostics.push(Diagnostic {
                    file_path: rel_manifest.to_string(),
                    plugin: rust_nurse_core::brand::APP_NAME.to_string(),
                    rule: "unpinned-git-dependency".to_string(),
                    severity: Severity::Warning,
                    category: Category::Security,
                    tier: Tier::P1,
                    title: Some("Unpinned git dependency".to_string()),
                    message: format!(
                        "Git dependency `{dep_name}` in [{section}] has no `rev` or `tag` pin."
                    ),
                    help: "Pin `rev = \"<commit-sha>\"` or `tag = \"...\"` for supply-chain safety."
                        .to_string(),
                    line: 1,
                    column: 1,
                    end_line: None,
                    end_column: None,
                    file_context: None,
                    code_snippet: None,
                });
            }
        }
    }
}
