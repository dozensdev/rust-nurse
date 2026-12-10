use rust_nurse_core::{
    Category, Diagnostic, FileContext, ProjectInfo, Severity, Tier, classify_file_context,
    list_rust_source_files,
};
use std::collections::HashSet;
use std::fs;

pub fn check_unused_dependencies(project: &ProjectInfo) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();

    for krate in &project.crates {
        if krate.dependencies.is_empty() {
            continue;
        }
        let rs_files: Vec<_> = list_rust_source_files(&krate.root_dir)
            .into_iter()
            .filter(|f| {
                let rel = f
                    .strip_prefix(&krate.root_dir)
                    .unwrap_or(f)
                    .to_string_lossy();
                !matches!(
                    classify_file_context(&rel),
                    Some(FileContext::Test | FileContext::Bench | FileContext::Example)
                )
            })
            .collect();
        if rs_files.is_empty() {
            continue;
        }

        let mut combined_source = String::new();
        for file in &rs_files {
            if let Ok(text) = fs::read_to_string(file) {
                combined_source.push_str(&strip_comments_and_strings(&text));
                combined_source.push('\n');
            }
        }

        let rel_manifest = krate
            .manifest_path
            .strip_prefix(&project.workspace_root)
            .unwrap_or(&krate.manifest_path)
            .to_string_lossy()
            .replace('\\', "/");

        let mut seen = HashSet::new();
        for dep in &krate.dependencies {
            if !seen.insert(dep.as_str()) {
                continue;
            }
            let ident = dep.replace('-', "_");
            // Check direct crate paths, use/extern crate, macro invocations, or common derive macros
            let is_derive_used = match dep.as_str() {
                "serde" => {
                    combined_source.contains("Serialize") || combined_source.contains("Deserialize")
                }
                "thiserror" => combined_source.contains("Error"),
                "clap" => {
                    combined_source.contains("Parser")
                        || combined_source.contains("Subcommand")
                        || combined_source.contains("ValueEnum")
                }
                _ => false,
            };
            let is_used = is_derive_used
                || combined_source.contains(&format!("{ident}::"))
                || combined_source.contains(&format!("use {ident}"))
                || combined_source.contains(&format!("extern crate {ident}"))
                || combined_source.contains(&format!("{ident}!"));

            if !is_used {
                diagnostics.push(Diagnostic {
                    file_path: rel_manifest.clone(),
                    plugin: rust_nurse_core::brand::APP_NAME.to_string(),
                    rule: "unused-dependency".to_string(),
                    severity: Severity::Warning,
                    category: Category::Maintainability,
                    tier: Tier::P3,
                    title: Some("Potentially unused crate dependency".to_string()),
                    message: format!(
                        "Dependency `{dep}` in crate `{}` has no direct reference in `.rs` sources.",
                        krate.name
                    ),
                    help: "Remove unused dependencies from Cargo.toml to speed up builds (or suppress if used via macro/feature).".to_string(),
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

    diagnostics
}

pub(crate) fn strip_comments_and_strings(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}
