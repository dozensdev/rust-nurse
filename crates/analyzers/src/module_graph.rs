use rust_nurse_core::brand::APP_NAME;
use rust_nurse_core::{
    Category, Diagnostic, ProjectInfo, Severity, Tier, exceeds_parse_nesting_depth,
    list_rust_source_files, normalize_path,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};
use syn::{ItemEnum, ItemFn, ItemMod, ItemStruct, ItemUse, UseTree, Visibility};

pub fn analyze_module_graph(project: &ProjectInfo) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();

    for krate in &project.crates {
        let src_dir = krate.root_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }

        let all_src_files: Vec<PathBuf> = list_rust_source_files(&src_dir)
            .into_iter()
            .map(normalize_path)
            .collect();
        if all_src_files.is_empty() {
            continue;
        }

        let mut entrypoints = Vec::new();
        for name in ["lib.rs", "main.rs"] {
            let candidate = normalize_path(src_dir.join(name));
            if candidate.is_file() {
                entrypoints.push(candidate);
            }
        }
        let bin_dir = src_dir.join("bin");
        if bin_dir.is_dir() {
            for f in list_rust_source_files(&bin_dir) {
                entrypoints.push(normalize_path(f));
            }
        }

        let mut reachable: HashSet<PathBuf> = HashSet::new();
        let mut queue: Vec<(PathBuf, String)> = entrypoints
            .into_iter()
            .map(|p| {
                let mod_name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("root")
                    .to_string();
                (p, mod_name)
            })
            .collect();

        let mut module_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut module_files: HashMap<String, String> = HashMap::new();
        let mut pub_items: Vec<(String, String, usize, usize)> = Vec::new();
        let mut all_source_text = String::new();

        while let Some((file_path, mod_name)) = queue.pop() {
            if !reachable.insert(file_path.clone()) {
                continue;
            }
            let Ok(content) = fs::read_to_string(&file_path) else {
                continue;
            };
            // Pathologically nested files would overflow the stack inside syn.
            if exceeds_parse_nesting_depth(&content) {
                continue;
            }
            all_source_text.push_str(&crate::unused_deps::strip_comments_and_strings(&content));
            all_source_text.push('\n');

            let rel_path = file_path
                .strip_prefix(&project.workspace_root)
                .unwrap_or(&file_path)
                .to_string_lossy()
                .replace('\\', "/");
            module_files.insert(mod_name.clone(), rel_path.clone());

            let Ok(parsed) = syn::parse_file(&content) else {
                continue;
            };

            let mut visitor = ModGraphVisitor {
                submods: Vec::new(),
                crate_imports: BTreeSet::new(),
                pub_items: Vec::new(),
                collect_pub: krate.is_bin && !krate.is_lib,
            };
            visitor.visit_file(&parsed);

            if !visitor.crate_imports.is_empty() {
                module_edges
                    .entry(mod_name.clone())
                    .or_default()
                    .extend(visitor.crate_imports);
            }
            for (item_name, line, col) in visitor.pub_items {
                pub_items.push((rel_path.clone(), item_name, line, col));
            }

            let parent_dir = file_path.parent().unwrap_or(&src_dir);
            let is_root_or_mod = matches!(
                file_path.file_name().and_then(|s| s.to_str()),
                Some("lib.rs" | "main.rs" | "mod.rs")
            );
            let stem = file_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");

            for submod in visitor.submods {
                if let Some(sub_path) =
                    resolve_submodule_path(parent_dir, is_root_or_mod, stem, &submod)
                {
                    queue.push((normalize_path(sub_path), submod));
                }
            }
        }

        // 1. Orphan .rs files under src/
        for file_path in &all_src_files {
            if !reachable.contains(file_path) {
                let rel_path = file_path
                    .strip_prefix(&project.workspace_root)
                    .unwrap_or(file_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                diagnostics.push(Diagnostic {
                    file_path: rel_path,
                    plugin: APP_NAME.to_string(),
                    rule: "unused-module-file".to_string(),
                    severity: Severity::Warning,
                    category: Category::Maintainability,
                    tier: Tier::P2,
                    title: Some("Orphan Rust file not wired into module tree".to_string()),
                    message: format!(
                        "File is under `src/` in `{}` but not declared via `mod` from crate root.",
                        krate.name
                    ),
                    help: "Declare `mod <name>;` in its parent module or delete the dead file."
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

        // 2. Circular module imports (`use crate::a` <-> `use crate::b`)
        for (a, b) in find_module_cycles(&module_edges) {
            if let Some(rel_path) = module_files.get(&a) {
                diagnostics.push(Diagnostic {
                    file_path: rel_path.clone(),
                    plugin: APP_NAME.to_string(),
                    rule: "circular-module-dependency".to_string(),
                    severity: Severity::Warning,
                    category: Category::Architecture,
                    tier: Tier::P2,
                    title: Some("Circular module dependency detected".to_string()),
                    message: format!("Module `{a}` and module `{b}` mutually import each other."),
                    help: "Extract shared types into a lower-level module to break the cycle."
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

        // 3. Unused `pub` items in binary-only crates
        if krate.is_bin && !krate.is_lib {
            for (rel_path, name, line, col) in pub_items {
                if count_occurrences(&all_source_text, &name) <= 1 {
                    diagnostics.push(Diagnostic {
                        file_path: rel_path,
                        plugin: APP_NAME.to_string(),
                        rule: "unused-pub-item".to_string(),
                        severity: Severity::Warning,
                        category: Category::Maintainability,
                        tier: Tier::P3,
                        title: Some("Potentially unused pub item in binary crate".to_string()),
                        message: format!(
                            "`pub` item `{name}` in binary crate `{}` appears unreferenced elsewhere.",
                            krate.name
                        ),
                        help: "Make it private or `pub(crate)`, or remove it if dead code."
                            .to_string(),
                        line,
                        column: col,
                        end_line: None,
                        end_column: None,
                        file_context: None,
                        code_snippet: None,
                    });
                }
            }
        }
    }

    diagnostics
}

fn resolve_submodule_path(
    parent_dir: &Path,
    is_root_or_mod: bool,
    parent_stem: &str,
    submod: &str,
) -> Option<PathBuf> {
    let base_dir = if is_root_or_mod {
        parent_dir.to_path_buf()
    } else {
        parent_dir.join(parent_stem)
    };
    let direct = base_dir.join(format!("{submod}.rs"));
    if direct.is_file() {
        return Some(direct);
    }
    let nested = base_dir.join(submod).join("mod.rs");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

fn find_module_cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<(String, String)> {
    let mut cycles = Vec::new();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    for (u, targets) in edges {
        for v in targets {
            if u != v && edges.get(v).is_some_and(|vt| vt.contains(u)) {
                let pair = if u < v {
                    (u.clone(), v.clone())
                } else {
                    (v.clone(), u.clone())
                };
                if seen_pairs.insert(pair.clone()) {
                    cycles.push(pair);
                }
            }
        }
    }
    cycles
}

fn count_occurrences(haystack: &str, ident: &str) -> usize {
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after_idx = abs + ident.len();
        let after_ok = after_idx >= haystack.len()
            || !haystack[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            count += 1;
            if count > 1 {
                break;
            }
        }
        start = abs + ident.len();
    }
    count
}

struct ModGraphVisitor {
    submods: Vec<String>,
    crate_imports: BTreeSet<String>,
    pub_items: Vec<(String, usize, usize)>,
    collect_pub: bool,
}

impl<'ast> Visit<'ast> for ModGraphVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if node.content.is_none() {
            self.submods.push(node.ident.to_string());
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_crate_use_targets(&node.tree, &mut self.crate_imports);
        visit::visit_item_use(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.collect_pub && matches!(node.vis, Visibility::Public(_)) && node.sig.ident != "main"
        {
            let sp = node.sig.ident.span().start();
            self.pub_items
                .push((node.sig.ident.to_string(), sp.line, sp.column + 1));
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.collect_pub && matches!(node.vis, Visibility::Public(_)) {
            let sp = node.ident.span().start();
            self.pub_items
                .push((node.ident.to_string(), sp.line, sp.column + 1));
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if self.collect_pub && matches!(node.vis, Visibility::Public(_)) {
            let sp = node.ident.span().start();
            self.pub_items
                .push((node.ident.to_string(), sp.line, sp.column + 1));
        }
        visit::visit_item_enum(self, node);
    }
}

fn collect_crate_use_targets(tree: &UseTree, out: &mut BTreeSet<String>) {
    if let UseTree::Path(p) = tree {
        if p.ident == "crate" {
            match &*p.tree {
                UseTree::Path(sub) => {
                    out.insert(sub.ident.to_string());
                }
                UseTree::Name(n) => {
                    out.insert(n.ident.to_string());
                }
                UseTree::Group(g) => {
                    for item in &g.items {
                        match item {
                            UseTree::Path(sub) => {
                                out.insert(sub.ident.to_string());
                            }
                            UseTree::Name(n) => {
                                out.insert(n.ident.to_string());
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
