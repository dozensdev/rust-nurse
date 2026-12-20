use rayon::prelude::*;
use rust_nurse_core::brand::APP_NAME;
use rust_nurse_core::cache::hash_bytes;
use rust_nurse_core::{
    Category, Diagnostic, ProjectInfo, Severity, Tier, exceeds_parse_nesting_depth,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ImplItemFn, ItemFn, ItemMod, Local, Pat};

const MIN_DUPLICATE_LINES: usize = 12;

#[derive(Clone)]
struct FnFingerprint {
    hash: String,
    name: String,
    file_path: String,
    line: usize,
    column: usize,
}

pub fn find_duplicate_functions(project: &ProjectInfo, files: &[PathBuf]) -> Vec<Diagnostic> {
    let entries: Vec<FnFingerprint> = files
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
            // Pathologically nested files would overflow the stack inside
            // syn; skip them here exactly like the per-file scanner does.
            if exceeds_parse_nesting_depth(&content) {
                return Vec::new();
            }
            let Ok(parsed) = syn::parse_file(&content) else {
                return Vec::new();
            };

            let mut collector = FnCollector {
                rel_path,
                in_test: false,
                out: Vec::new(),
            };
            collector.visit_file(&parsed);
            collector.out
        })
        .collect();

    let mut groups: HashMap<String, Vec<FnFingerprint>> = HashMap::new();
    for entry in entries {
        groups.entry(entry.hash.clone()).or_default().push(entry);
    }

    let mut diagnostics = Vec::new();
    for (_, mut group) in groups {
        if group.len() < 2 {
            continue;
        }
        group.sort_by(|a, b| a.file_path.cmp(&b.file_path).then(a.line.cmp(&b.line)));
        let first = &group[0];
        for dup in group.iter().skip(1) {
            diagnostics.push(Diagnostic {
                file_path: dup.file_path.clone(),
                plugin: APP_NAME.to_string(),
                rule: "duplicate-function".to_string(),
                severity: Severity::Warning,
                category: Category::Maintainability,
                tier: Tier::P2,
                title: Some("Duplicate function body detected".to_string()),
                message: format!(
                    "Function `{}` duplicates `{}` at {}:{}.",
                    dup.name, first.name, first.file_path, first.line
                ),
                help: "Extract the shared logic into one reusable helper function.".to_string(),
                line: dup.line,
                column: dup.column,
                end_line: None,
                end_column: None,
                file_context: None,
                code_snippet: None,
            });
        }
    }

    diagnostics
}

struct FnCollector {
    rel_path: String,
    in_test: bool,
    out: Vec<FnFingerprint>,
}

impl FnCollector {
    fn record(&mut self, name: &str, block: &syn::Block, span: proc_macro2::Span) {
        if self.in_test {
            return;
        }
        let line_count = block
            .span()
            .end()
            .line
            .saturating_sub(block.span().start().line)
            + 1;
        if line_count < MIN_DUPLICATE_LINES {
            return;
        }

        let raw_ast = format!("{:?}", block.stmts);
        if raw_ast.len() < 120 {
            return;
        }

        // `syn`'s Debug output embeds token byte spans, which differ per position
        // in the file. Strip them so identical bodies hash equal regardless of
        // where they appear.
        let mut normalized = strip_span_debug(&raw_ast);

        // Alpha-normalize local variable names (`let x = ...`) so renamed locals
        // still match. Debug renders identifiers as `Ident { sym: x, ... }`.
        let mut local_names = Vec::new();
        for stmt in &block.stmts {
            collect_stmt_locals(stmt, &mut local_names);
        }
        for (idx, local) in local_names.iter().enumerate() {
            let needle = format!("sym: {local},");
            let replacement = format!("sym: _v{idx},");
            normalized = normalized.replace(&needle, &replacement);
        }

        self.out.push(FnFingerprint {
            hash: hash_bytes(normalized.as_bytes()),
            name: name.to_string(),
            file_path: self.rel_path.clone(),
            line: span.start().line,
            column: span.start().column + 1,
        });
    }
}

fn collect_stmt_locals(stmt: &syn::Stmt, out: &mut Vec<String>) {
    if let syn::Stmt::Local(Local { pat, .. }) = stmt {
        collect_pat_idents(pat, out);
    }
}

/// Removes `span: ...` fragments from `syn`'s `Debug` output so structural
/// comparisons ignore source positions.
fn strip_span_debug(input: &str) -> String {
    const PREFIX: &str = "span: ";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(PREFIX) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + PREFIX.len()..];
        let consumed = if let Some(after_bytes) = after.strip_prefix("bytes(") {
            match after_bytes.find(')') {
                Some(end) => PREFIX.len() + "bytes(".len() + end + 1,
                None => rest.len() - idx,
            }
        } else if after.starts_with("Span") {
            PREFIX.len() + "Span".len()
        } else {
            let end = after.find([',', '}']).unwrap_or(after.len());
            PREFIX.len() + end
        };
        rest = &rest[idx + consumed..];
    }
    out.push_str(rest);
    out
}

fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            if !out.contains(&name) {
                out.push(name);
            }
        }
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_idents(elem, out);
            }
        }
        _ => {}
    }
}

impl<'ast> Visit<'ast> for FnCollector {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let prev = self.in_test;
        if node.ident == "tests" || node.attrs.iter().any(|a| a.path().is_ident("cfg")) {
            self.in_test = true;
        }
        visit::visit_item_mod(self, node);
        self.in_test = prev;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.record(&node.sig.ident.to_string(), &node.block, node.sig.span());
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.record(&node.sig.ident.to_string(), &node.block, node.sig.span());
        visit::visit_impl_item_fn(self, node);
    }
}
