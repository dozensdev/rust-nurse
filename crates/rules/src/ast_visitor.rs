use crate::registry::{find_rule, should_enable_rule};
use regex::Regex;
use rust_nurse_core::{Diagnostic, NurseConfig, ProjectInfo};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use syn::parse::Parser as _;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprAsync, ExprBinary, ExprBlock, ExprCall, ExprCast,
    ExprForLoop, ExprIf, ExprLit, ExprLoop, ExprMacro, ExprMatch, ExprMethodCall, ExprUnsafe,
    ExprWhile, ImplItemFn, Item, ItemEnum, ItemFn, ItemImpl, ItemMod, ItemStatic, ItemStruct,
    ItemUse, Lit, Local, Macro, Member, Pat, Path, StaticMutability, Stmt, StmtMacro, Token, Type,
    UseTree, Visibility,
};

pub struct AstScanContext<'a> {
    pub rel_path: &'a str,
    pub lines: &'a [String],
    pub enabled_rules: HashSet<&'a str>,
    pub is_lib_crate: bool,
    pub max_function_lines: usize,
    pub max_function_args: usize,
    pub max_nesting_depth: usize,
}

impl<'a> AstScanContext<'a> {
    pub fn from_project(
        rel_path: &'a str,
        lines: &'a [String],
        project: &ProjectInfo,
        config: &NurseConfig,
        is_lib_crate: bool,
    ) -> Self {
        let enabled_rules = crate::registry::RULE_REGISTRY
            .iter()
            .filter(|r| should_enable_rule(r, project))
            .map(|r| r.id.as_str())
            .collect();

        Self {
            rel_path,
            lines,
            enabled_rules,
            is_lib_crate,
            max_function_lines: config.max_function_lines.unwrap_or(100),
            max_function_args: config.max_function_args.unwrap_or(7),
            max_nesting_depth: config.max_nesting_depth.unwrap_or(5),
        }
    }
}

pub fn run_ast_rules(ctx: &AstScanContext<'_>, file: &syn::File) -> Vec<Diagnostic> {
    let manual_debug_types = collect_manual_debug_types(file);
    let tainted_return_fns = collect_tainted_return_fns(file);
    let mut visitor = RuleVisitor {
        ctx,
        manual_debug_types,
        tainted_return_fns,
        aliases: HashMap::new(),
        tainted_vars: HashSet::new(),
        sanitized_vars: HashSet::new(),
        float_vars: HashSet::new(),
        int_vars: HashMap::new(),
        pub_fn_params: HashSet::new(),
        diagnostics: Vec::new(),
        in_test: false,
        in_async: false,
        in_main: false,
        in_unsafe_fn: false,
        in_else_chain: false,
        loop_depth: 0,
        nesting_depth: 0,
    };
    visitor.visit_file(file);
    visitor.diagnostics
}

/// Bit width of an integer primitive type (`None` for non-integers).
fn int_type_width(ty: &Type) -> Option<u32> {
    if let Type::Path(tp) = ty {
        return match path_to_string(&tp.path).as_str() {
            "u8" | "i8" => Some(8),
            "u16" | "i16" => Some(16),
            "u32" | "i32" => Some(32),
            "u64" | "i64" | "usize" | "isize" => Some(64),
            "u128" | "i128" => Some(128),
            _ => None,
        };
    }
    None
}

struct RuleVisitor<'a, 'b> {
    ctx: &'a AstScanContext<'b>,
    manual_debug_types: HashSet<String>,
    tainted_return_fns: HashSet<String>,
    aliases: HashMap<String, String>,
    tainted_vars: HashSet<String>,
    sanitized_vars: HashSet<String>,
    float_vars: HashSet<String>,
    int_vars: HashMap<String, u32>,
    pub_fn_params: HashSet<String>,
    diagnostics: Vec<Diagnostic>,
    in_test: bool,
    in_async: bool,
    in_main: bool,
    in_unsafe_fn: bool,
    in_else_chain: bool,
    loop_depth: usize,
    nesting_depth: usize,
}

impl<'a, 'b> RuleVisitor<'a, 'b> {
    fn emit(&mut self, rule_id: &str, span: proc_macro2::Span, message: String) {
        self.emit_with_severity(rule_id, span, message, None);
    }

    fn emit_with_severity(
        &mut self,
        rule_id: &str,
        span: proc_macro2::Span,
        message: String,
        severity_override: Option<rust_nurse_core::Severity>,
    ) {
        if !self.ctx.enabled_rules.contains(rule_id) {
            return;
        }
        let Some(meta) = find_rule(rule_id) else {
            return;
        };
        let start = span.start();
        let end = span.end();
        let snippet = self
            .ctx
            .lines
            .get(start.line.saturating_sub(1))
            .map(|s| s.trim().to_string());

        self.diagnostics.push(Diagnostic {
            file_path: self.ctx.rel_path.to_string(),
            plugin: meta.plugin.clone(),
            rule: meta.id.clone(),
            severity: severity_override.unwrap_or(meta.default_severity),
            category: meta.category,
            tier: meta.tier,
            title: Some(meta.title.clone()),
            message,
            help: meta.help.clone(),
            line: start.line,
            column: start.column + 1,
            end_line: Some(end.line),
            end_column: Some(end.column + 1),
            file_context: None,
            code_snippet: snippet,
        });
    }

    fn has_safety_comment_above(&self, line: usize) -> bool {
        // Walk upward past blank lines and comments (not just a fixed 3-line
        // window) so a SAFETY comment separated by further comments or blanks
        // is still honored. Any code or attribute in between breaks adjacency.
        let idx = line.saturating_sub(1);
        for offset in 0..=15 {
            let Some(target_idx) = idx.checked_sub(offset) else {
                break;
            };
            let Some(text) = self.ctx.lines.get(target_idx) else {
                break;
            };
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("//") || trimmed.starts_with("/*") {
                if is_substantive_safety_comment(trimmed) {
                    return true;
                }
                continue;
            }
            // The target line itself (offset 0) may carry a trailing comment;
            // anything else that is code breaks adjacency.
            if offset == 0 {
                continue;
            }
            break;
        }
        false
    }

    fn resolve_path(&self, path: &Path) -> String {
        let raw = path_to_string(path);
        let mut segments = raw.split("::");
        let Some(first) = segments.next() else {
            return raw;
        };
        if let Some(resolved) = self.aliases.get(first) {
            let rest: Vec<&str> = segments.collect();
            if rest.is_empty() {
                return resolved.clone();
            }
            return format!("{resolved}::{}", rest.join("::"));
        }
        raw
    }

    #[allow(clippy::too_many_arguments)]
    fn check_fn_common(
        &mut self,
        name: &str,
        attrs: &[Attribute],
        is_async: bool,
        is_unsafe: bool,
        arg_count: usize,
        span: proc_macro2::Span,
        block: &Block,
        fn_floats: HashSet<String>,
        fn_ints: HashMap<String, u32>,
    ) {
        let prev_test = self.in_test;
        let prev_async = self.in_async;
        let prev_main = self.in_main;
        let prev_unsafe_fn = self.in_unsafe_fn;
        let prev_nesting = self.nesting_depth;
        let prev_tainted = std::mem::take(&mut self.tainted_vars);
        let prev_sanitized = std::mem::take(&mut self.sanitized_vars);
        let prev_floats = std::mem::replace(&mut self.float_vars, fn_floats);
        let prev_ints = std::mem::take(&mut self.int_vars);

        if has_test_attr(attrs) {
            self.in_test = true;
        }
        if is_async {
            self.in_async = true;
        }
        if name == "main" {
            self.in_main = true;
        }
        if is_unsafe {
            // Inside an `unsafe fn` the signature-level SAFETY comment covers
            // the whole body; inner `unsafe` blocks need no extra comment.
            self.in_unsafe_fn = true;
        }
        self.nesting_depth = 0;
        self.int_vars = fn_ints;

        if is_unsafe && !self.in_test && !self.has_safety_comment_above(span.start().line) {
            self.emit(
                "no-unsafe-without-safety-comment",
                span,
                format!("`unsafe fn {name}` is missing a `// SAFETY:` comment."),
            );
        }

        if !self.in_test {
            let line_count = block
                .span()
                .end()
                .line
                .saturating_sub(block.span().start().line)
                + 1;
            if line_count > self.ctx.max_function_lines {
                self.emit(
                    "large-function",
                    span,
                    format!(
                        "Function `{name}` is {line_count} lines long (limit: {}).",
                        self.ctx.max_function_lines
                    ),
                );
            }

            if arg_count > self.ctx.max_function_args {
                self.emit(
                    "excessive-arguments",
                    span,
                    format!(
                        "Function `{name}` takes {arg_count} arguments (limit: {}).",
                        self.ctx.max_function_args
                    ),
                );
            }
        }

        visit::visit_block(self, block);

        self.in_test = prev_test;
        self.in_async = prev_async;
        self.in_main = prev_main;
        self.in_unsafe_fn = prev_unsafe_fn;
        self.nesting_depth = prev_nesting;
        self.tainted_vars = prev_tainted;
        self.sanitized_vars = prev_sanitized;
        self.float_vars = prev_floats;
        self.int_vars = prev_ints;
        self.pub_fn_params.clear();
    }
}

impl<'ast, 'a, 'b> Visit<'ast> for RuleVisitor<'a, 'b> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        for attr in &node.attrs {
            if is_global_allow_warnings(attr) {
                self.emit(
                    "no-global-allow-warnings",
                    attr.span(),
                    "Crate-wide `#![allow(warnings)]` suppresses compiler and Clippy safety nets."
                        .to_string(),
                );
            }
        }
        visit::visit_file(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if matches!(node.mutability, StaticMutability::Mut(_)) && !self.in_test {
            self.emit(
                "no-static-mut",
                node.ident.span(),
                format!(
                    "`static mut {}` is UB-prone in concurrent Rust.",
                    node.ident
                ),
            );
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_use_aliases(&node.tree, String::new(), &mut self.aliases);
        if !self.in_test {
            if let Some(root) = use_tree_root_ident(&node.tree) {
                let root_lower = root.to_ascii_lowercase();
                if root_lower == "md5" || root_lower == "sha1" {
                    self.emit(
                        "no-weak-crypto",
                        node.use_token.span,
                        format!(
                            "`{root}` weak hash crate imported; MD5/SHA-1 are collision-vulnerable — use SHA-2 (`sha2`) or BLAKE3."
                        ),
                    );
                }
            }
        }
        if self.ctx.is_lib_crate
            && !self.in_test
            && matches!(node.vis, Visibility::Public(_))
            && use_tree_has_glob(&node.tree)
        {
            self.emit(
                "avoid-wildcard-reexport",
                node.use_token.span,
                "`pub use *` obscures the public API surface and risks SemVer breakage."
                    .to_string(),
            );
        }
        visit::visit_item_use(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.ctx.is_lib_crate
            && !self.in_test
            && matches!(node.vis, Visibility::Public(_))
            && !has_derive_debug(&node.attrs)
            && !self.manual_debug_types.contains(&node.ident.to_string())
        {
            self.emit(
                "missing-debug-on-pub-type",
                node.ident.span(),
                format!("Public struct `{}` does not derive `Debug`.", node.ident),
            );
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if self.ctx.is_lib_crate
            && !self.in_test
            && matches!(node.vis, Visibility::Public(_))
            && !has_derive_debug(&node.attrs)
            && !self.manual_debug_types.contains(&node.ident.to_string())
        {
            self.emit(
                "missing-debug-on-pub-type",
                node.ident.span(),
                format!("Public enum `{}` does not derive `Debug`.", node.ident),
            );
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if node.unsafety.is_some()
            && !self.in_test
            && !self.has_safety_comment_above(node.span().start().line)
        {
            self.emit(
                "no-unsafe-impl-without-safety",
                node.impl_token.span,
                "`unsafe impl` is missing a `// SAFETY:` comment.".to_string(),
            );
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if !self.in_test {
            if let Some(init) = &node.init {
                if matches!(node.pat, Pat::Wild(_)) {
                    if is_lock_guard_expr(&init.expr) {
                        self.emit(
                            "no-drop-lock-guard",
                            node.pat.span(),
                            "`let _ = ...lock()` drops the lock guard immediately; bind to `_guard`."
                                .to_string(),
                        );
                    } else if is_dropped_future_expr(&init.expr, &|p| self.resolve_path(p)) {
                        self.emit(
                            "no-dropped-future",
                            node.pat.span(),
                            "Future or async block discarded with `let _ = ...`; `.await` or track it."
                                .to_string(),
                        );
                    }
                } else if let Some(var_name) = extract_pat_ident(&node.pat) {
                    if is_float_pat_type(&node.pat) || is_float_literal(&init.expr) {
                        self.float_vars.insert(var_name.clone());
                    }
                    if let Some(width) = pat_int_width(&node.pat) {
                        self.int_vars.insert(var_name.clone(), width);
                    } else if let Expr::Lit(ExprLit {
                        lit: Lit::Int(li), ..
                    }) = &*init.expr
                    {
                        if let Some(width) = int_suffix_width(li.suffix()) {
                            self.int_vars.insert(var_name.clone(), width);
                        }
                    }
                    if is_sanitized_path_expr(&init.expr) {
                        self.tainted_vars.remove(&var_name);
                        self.sanitized_vars.insert(var_name);
                    } else if let Some(component) = extract_joined_component_expr(&init.expr) {
                        if !is_unsanitized_join_component(
                            component,
                            &self.tainted_vars,
                            &self.sanitized_vars,
                            &self.pub_fn_params,
                        ) {
                            self.tainted_vars.remove(&var_name);
                            self.sanitized_vars.insert(var_name);
                        } else {
                            self.tainted_vars.insert(var_name);
                        }
                    } else if is_tainted_expr(
                        &init.expr,
                        &self.tainted_vars,
                        &std::collections::HashSet::new(),
                        &self.tainted_return_fns,
                    ) {
                        self.tainted_vars.insert(var_name);
                    }
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let prev_test = self.in_test;
        if has_test_attr(&node.attrs) || node.ident == "tests" {
            self.in_test = true;
        }
        visit::visit_item_mod(self, node);
        self.in_test = prev_test;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let prev_params = std::mem::take(&mut self.pub_fn_params);
        if matches!(node.vis, Visibility::Public(_)) {
            self.pub_fn_params = collect_pub_string_params(&node.sig);
        }
        let fn_floats = collect_float_params(&node.sig);
        let fn_ints = collect_int_params(&node.sig);
        let name = node.sig.ident.to_string();
        let is_async = node.sig.asyncness.is_some();
        let is_unsafe = node.sig.unsafety.is_some();
        let arg_count = node.sig.inputs.len();
        self.check_fn_common(
            &name,
            &node.attrs,
            is_async,
            is_unsafe,
            arg_count,
            node.sig.span(),
            &node.block,
            fn_floats,
            fn_ints,
        );
        self.pub_fn_params = prev_params;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        let prev_params = std::mem::take(&mut self.pub_fn_params);
        if matches!(node.vis, Visibility::Public(_)) {
            self.pub_fn_params = collect_pub_string_params(&node.sig);
        }
        let fn_floats = collect_float_params(&node.sig);
        let fn_ints = collect_int_params(&node.sig);
        let name = node.sig.ident.to_string();
        let is_async = node.sig.asyncness.is_some();
        let is_unsafe = node.sig.unsafety.is_some();
        let arg_count = node.sig.inputs.len();
        self.check_fn_common(
            &name,
            &node.attrs,
            is_async,
            is_unsafe,
            arg_count,
            node.sig.span(),
            &node.block,
            fn_floats,
            fn_ints,
        );
        self.pub_fn_params = prev_params;
    }

    fn visit_expr_async(&mut self, node: &'ast ExprAsync) {
        let prev_async = self.in_async;
        self.in_async = true;
        visit::visit_expr_async(self, node);
        self.in_async = prev_async;
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if !self.in_test
            && !self.in_unsafe_fn
            && !self.has_safety_comment_above(node.span().start().line)
        {
            self.emit(
                "no-unsafe-without-safety-comment",
                node.unsafe_token.span,
                "`unsafe` block is missing a `// SAFETY:` comment.".to_string(),
            );
        }
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        self.loop_depth += 1;
        self.nesting_depth += 1;
        if !self.in_test && self.nesting_depth == self.ctx.max_nesting_depth + 1 {
            self.emit(
                "deep-nesting",
                node.for_token.span,
                format!(
                    "Control flow nesting depth exceeds {}.",
                    self.ctx.max_nesting_depth
                ),
            );
        }
        visit::visit_expr_for_loop(self, node);
        self.nesting_depth -= 1;
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.loop_depth += 1;
        self.nesting_depth += 1;
        if !self.in_test && self.nesting_depth == self.ctx.max_nesting_depth + 1 {
            self.emit(
                "deep-nesting",
                node.while_token.span,
                format!(
                    "Control flow nesting depth exceeds {}.",
                    self.ctx.max_nesting_depth
                ),
            );
        }
        visit::visit_expr_while(self, node);
        self.nesting_depth -= 1;
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        self.loop_depth += 1;
        self.nesting_depth += 1;
        if !self.in_test && self.nesting_depth == self.ctx.max_nesting_depth + 1 {
            self.emit(
                "deep-nesting",
                node.loop_token.span,
                format!(
                    "Control flow nesting depth exceeds {}.",
                    self.ctx.max_nesting_depth
                ),
            );
        }
        visit::visit_expr_loop(self, node);
        self.nesting_depth -= 1;
        self.loop_depth -= 1;
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        // `else if` chains are idiomatic dispatch, not nested control flow:
        // only the first `if` of a chain counts toward nesting depth.
        let chain_eligible = !self.in_else_chain;
        if chain_eligible {
            self.nesting_depth += 1;
        }
        if !self.in_test && chain_eligible && self.nesting_depth == self.ctx.max_nesting_depth + 1 {
            self.emit(
                "deep-nesting",
                node.if_token.span,
                format!(
                    "Control flow nesting depth exceeds {}.",
                    self.ctx.max_nesting_depth
                ),
            );
        }
        visit::visit_expr(self, &node.cond);
        visit::visit_block(self, &node.then_branch);
        if let Some((_, else_expr)) = &node.else_branch {
            let prev = self.in_else_chain;
            self.in_else_chain = true;
            visit::visit_expr(self, else_expr);
            self.in_else_chain = prev;
        }
        // Early-return `if !path.starts_with(&base) { return / bail!(...); }`
        // guards validate `path` against the base directory for subsequent
        // statements in the same scope.
        if node.else_branch.is_none() && block_always_exits(&node.then_branch) {
            if let Some(guarded) = extract_negated_starts_with_ident(&node.cond) {
                self.tainted_vars.remove(&guarded);
                self.sanitized_vars.insert(guarded);
            }
        }
        if chain_eligible {
            self.nesting_depth -= 1;
        }
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        self.nesting_depth += 1;
        if !self.in_test && self.nesting_depth == self.ctx.max_nesting_depth + 1 {
            self.emit(
                "deep-nesting",
                node.match_token.span,
                format!(
                    "Control flow nesting depth exceeds {}.",
                    self.ctx.max_nesting_depth
                ),
            );
        }
        if !self.in_test {
            for arm in &node.arms {
                if is_err_wildcard_pat(&arm.pat) && is_empty_block_expr(&arm.body) {
                    self.emit(
                        "no-silent-error-drop",
                        arm.pat.span(),
                        "Empty `Err(_) => {}` match arm silently swallows errors.".to_string(),
                    );
                }
            }
        }
        visit::visit_expr_match(self, node);
        self.nesting_depth -= 1;
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if !self.in_test
            && matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
            && (is_float_expr(&node.left, &self.float_vars)
                || is_float_expr(&node.right, &self.float_vars))
        {
            self.emit(
                "no-float-eq",
                node.op.span(),
                "Direct `==`/`!=` comparison on floats can fail due to rounding.".to_string(),
            );
        }
        if !self.in_test
            && matches!(node.op, BinOp::Eq(_) | BinOp::Gt(_) | BinOp::Ne(_))
            && ((is_chars_count_call(&node.left) && is_zero_int_literal(&node.right))
                || (is_chars_count_call(&node.right) && is_zero_int_literal(&node.left)))
        {
            self.emit(
                "no-chars-count-is-empty",
                node.op.span(),
                "Use `.is_empty()` (O(1)) instead of `.chars().count() == 0`.".to_string(),
            );
        }
        if !self.in_test
            && matches!(node.op, BinOp::Div(_) | BinOp::Rem(_))
            && is_zero_int_literal(&node.right)
        {
            self.emit(
                "no-div-by-zero",
                node.op.span(),
                "Division or modulo by literal zero will panic at runtime.".to_string(),
            );
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();

        if !self.in_test && (method == "unwrap" || method == "expect") {
            self.emit(
                "no-unwrap-in-prod",
                node.method.span(),
                format!("`.{method}()` can panic at runtime in production code."),
            );
        }

        if !self.in_test && self.loop_depth > 0 && method == "clone" {
            self.emit(
                "no-clone-in-loop",
                node.method.span(),
                "`.clone()` called inside a loop; consider borrowing or hoisting.".to_string(),
            );
        }

        if (method == "len" || method == "is_empty")
            && is_collect_vec_call(&node.receiver)
            && !self.in_test
        {
            self.emit(
                "no-vec-collect-len",
                node.method.span(),
                format!(
                    "Collecting into `Vec` only to call `.{method}()` wastes a heap allocation."
                ),
            );
        }

        if method == "unwrap_or" && !self.in_test {
            if is_map_method_call(&node.receiver) {
                self.emit(
                    "no-map-unwrap-or",
                    node.method.span(),
                    "`.map(...).unwrap_or(...)` can be simplified to `.map_or(...)`.".to_string(),
                );
            } else if let Some(arg) = node.args.first() {
                if is_eager_alloc_expr(arg) {
                    self.emit(
                        "no-unwrap-or-else-default",
                        node.method.span(),
                        "`.unwrap_or(...)` evaluates its fallback eagerly; use `.unwrap_or_else(...)`."
                            .to_string(),
                    );
                }
            }
        }

        if method == "push_str" && !self.in_test {
            if let Some(arg) = node.args.first() {
                if contains_format_macro(arg) {
                    self.emit(
                        "no-string-push-str-format",
                        node.method.span(),
                        "`.push_str(&format!(...))` allocates a temporary `String`; use `write!`."
                            .to_string(),
                    );
                }
                if is_tainted_expr(
                    arg,
                    &self.tainted_vars,
                    &self.pub_fn_params,
                    &self.tainted_return_fns,
                ) {
                    if let Expr::Path(p) = &*node.receiver {
                        if let Some(ident) = p.path.get_ident() {
                            self.tainted_vars.insert(ident.to_string());
                        }
                    }
                }
            }
        }

        if self.in_async
            && !self.in_test
            && (method == "output" || method == "status")
            && is_any_command_chain(&node.receiver, &|p| self.resolve_path(p))
        {
            self.emit(
                "no-blocking-in-async",
                node.method.span(),
                format!("Blocking `Command::{method}()` inside an `async` context."),
            );
        }

        if (method == "arg" || method == "args")
            && !self.in_test
            && node.args.iter().any(|a| {
                is_tainted_expr(
                    a,
                    &self.tainted_vars,
                    &self.pub_fn_params,
                    &self.tainted_return_fns,
                )
            })
            && is_shell_command_chain(&node.receiver)
        {
            self.emit(
                "no-command-shell-injection",
                node.method.span(),
                "Passing `format!()` to a shell `Command` risks command injection.".to_string(),
            );
        }

        if method == "assume_init"
            && !self.in_test
            && !self.has_safety_comment_above(node.method.span().start().line)
        {
            self.emit(
                "no-assume-init",
                node.method.span(),
                "`.assume_init()` requires a substantive `// SAFETY:` initialization proof."
                    .to_string(),
            );
        }

        if (method == "get" || method == "post" || method == "put" || method == "delete")
            && !self.in_test
            && is_http_client_receiver(&node.receiver)
        {
            if let Some(arg) = node.args.first() {
                if is_tainted_or_format(arg, &self.tainted_vars) {
                    self.emit(
                        "no-ssrf-format-url",
                        node.method.span(),
                        format!(
                            "HTTP `.{method}(...)` called with dynamically formatted URL (SSRF risk)."
                        ),
                    );
                } else if self.ctx.is_lib_crate
                    // `.get()` on a loosely "client"-named receiver is very
                    // often a plain map/KV lookup; only raise the
                    // unvalidated-parameter warning for non-GET verbs and
                    // receivers that name a known HTTP crate.
                    && method != "get"
                    && is_strict_http_client_receiver(&node.receiver)
                    && is_direct_pub_param(arg, &self.pub_fn_params)
                {
                    self.emit_with_severity(
                        "no-ssrf-format-url",
                        node.method.span(),
                        format!(
                            "HTTP `.{method}(...)` called with unvalidated public string parameter (SSRF risk)."
                        ),
                        Some(rust_nurse_core::Severity::Warning),
                    );
                }
            }
        }

        if method == "nth" && !self.in_test {
            if let Some(arg) = node.args.first() {
                if is_zero_int_literal(arg) {
                    self.emit(
                        "no-iter-nth-zero",
                        node.method.span(),
                        "Use `.next()` instead of `.nth(0)`.".to_string(),
                    );
                }
            }
        }

        if (method == "get_unchecked" || method == "get_unchecked_mut")
            && !self.in_test
            && !self.has_safety_comment_above(node.method.span().start().line)
        {
            self.emit(
                "no-get-unchecked",
                node.method.span(),
                format!("`.{method}()` bypasses bounds checks and needs a `// SAFETY:` comment."),
            );
        }

        if method == "join" && !self.in_test && is_temp_dir_call(&node.receiver) {
            if let Some(Expr::Lit(ExprLit {
                lit: Lit::Str(_), ..
            })) = node.args.first()
            {
                self.emit(
                    "no-temp-dir-fixed-path",
                    node.method.span(),
                    "Joining a fixed filename onto `temp_dir()` risks symlink/TOCTOU races; use `tempfile`."
                        .to_string(),
                );
            }
        }

        if method == "danger_accept_invalid_certs" || method == "danger_accept_invalid_hostnames" {
            if let Some(Expr::Lit(lit)) = node.args.first() {
                if let syn::Lit::Bool(b) = &lit.lit {
                    if b.value {
                        self.emit(
                            "no-tls-verify-disabled",
                            node.method.span(),
                            format!("TLS verification disabled via `.{method}(true)`."),
                        );
                    }
                }
            }
        }

        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(expr_path) = &*node.func {
            let path_str = self.resolve_path(&expr_path.path);

            if matches_path_tail(&path_str, "mem::transmute") || path_str == "transmute" {
                self.emit(
                    "no-mem-transmute",
                    expr_path.span(),
                    "Avoid `std::mem::transmute`; prefer safe typed conversions.".to_string(),
                );
            }

            if (matches_path_tail(&path_str, "mem::forget") || path_str == "forget")
                && !self.in_test
            {
                self.emit(
                    "no-mem-forget",
                    expr_path.span(),
                    "Avoid `mem::forget`; use `ManuallyDrop` or RAII ownership.".to_string(),
                );
            }

            if matches_path_tail(&path_str, "Box::leak") && !self.in_test {
                self.emit(
                    "no-box-leak",
                    expr_path.span(),
                    "`Box::leak` permanently leaks heap memory; prefer `Arc` or `OnceLock`."
                        .to_string(),
                );
            }

            if matches_path_tail(&path_str, "CorsLayer::permissive")
                || matches_path_tail(&path_str, "Cors::permissive")
            {
                self.emit(
                    "no-permissive-cors",
                    expr_path.span(),
                    "Permissive CORS allows any origin, method, and header.".to_string(),
                );
            }

            if matches_path_tail(&path_str, "DefaultBodyLimit::disable") {
                self.emit(
                    "no-unbounded-body-limit",
                    expr_path.span(),
                    "`DefaultBodyLimit::disable()` removes request size protection.".to_string(),
                );
            }

            if matches_path_tail(&path_str, "Md5::new")
                || matches_path_tail(&path_str, "Sha1::new")
                || matches_path_tail(&path_str, "md5::compute")
                || path_str.contains("sha1::Sha1")
            {
                self.emit(
                    "no-weak-crypto",
                    expr_path.span(),
                    format!("Weak cryptographic hash `{path_str}` is collision-vulnerable."),
                );
            }

            if matches_path_tail(&path_str, "Command::new") && !self.in_test {
                if let Some(arg) = node.args.first() {
                    if is_tainted_or_format(arg, &self.tainted_vars) {
                        self.emit(
                            "no-command-shell-injection",
                            expr_path.span(),
                            "`Command::new` called with a formatted or user-controlled executable string."
                                .to_string(),
                        );
                    } else if self.ctx.is_lib_crate && is_direct_pub_param(arg, &self.pub_fn_params)
                    {
                        self.emit_with_severity(
                            "no-command-shell-injection",
                            expr_path.span(),
                            "`Command::new` receives an unvalidated public string parameter; allow-list executable paths."
                                .to_string(),
                            Some(rust_nurse_core::Severity::Warning),
                        );
                    }
                }
            }

            if !self.in_test
                && (path_str.contains("reqwest")
                    || path_str.contains("ureq")
                    || path_str.contains("surf"))
                && (matches_path_tail(&path_str, "get")
                    || matches_path_tail(&path_str, "post")
                    || matches_path_tail(&path_str, "put")
                    || matches_path_tail(&path_str, "delete"))
            {
                if let Some(arg) = node.args.first() {
                    if is_tainted_or_format(arg, &self.tainted_vars) {
                        self.emit(
                            "no-ssrf-format-url",
                            expr_path.span(),
                            format!(
                                "`{path_str}` called with dynamically formatted URL (SSRF risk)."
                            ),
                        );
                    }
                }
            }

            if self.in_async && !self.in_test && path_str.starts_with("reqwest::blocking") {
                self.emit(
                    "no-blocking-reqwest-in-async",
                    expr_path.span(),
                    format!("`{path_str}` blocks the async executor thread."),
                );
            }

            if self.in_async
                && !self.in_test
                && (path_str == "std::sync::Mutex::new" || path_str == "std::sync::RwLock::new")
            {
                self.emit(
                    "no-std-mutex-in-async",
                    expr_path.span(),
                    format!("`{path_str}` inside async code can deadlock across `.await`."),
                );
            }

            if (path_str == "std::env::set_var"
                || path_str == "env::set_var"
                || path_str == "std::env::remove_var"
                || path_str == "env::remove_var")
                && !self.in_test
            {
                self.emit(
                    "no-env-set-var",
                    expr_path.span(),
                    format!("`{path_str}` mutates process environment and is unsound in multi-threaded code."),
                );
            }

            if self.ctx.is_lib_crate
                && !self.in_test
                && (path_str == "std::process::exit" || path_str == "process::exit")
            {
                self.emit(
                    "no-std-exit-in-lib",
                    expr_path.span(),
                    "`process::exit` inside a library terminates the caller without running destructors."
                        .to_string(),
                );
            }

            if path_str == "std::mem::zeroed"
                || path_str == "mem::zeroed"
                || path_str == "std::mem::uninitialized"
                || path_str == "mem::uninitialized"
            {
                self.emit(
                    "no-mem-zeroed",
                    expr_path.span(),
                    format!("`{path_str}` causes UB on non-zeroable types; use `MaybeUninit<T>`."),
                );
            }

            if path_str == "Vec::with_capacity" && !self.in_test {
                if let Some(arg) = node.args.first() {
                    if is_zero_int_literal(arg) {
                        self.emit(
                            "no-vec-with-capacity-zero",
                            expr_path.span(),
                            "Use `Vec::new()` instead of `Vec::with_capacity(0)`.".to_string(),
                        );
                    }
                }
            }

            if self.ctx.is_lib_crate
                && !self.in_test
                && (path_str == "std::panic::catch_unwind" || path_str == "panic::catch_unwind")
            {
                self.emit(
                    "no-catch-unwind-in-lib",
                    expr_path.span(),
                    "Avoid `catch_unwind` in libraries; return `Result` instead.".to_string(),
                );
            }

            if self.in_async
                && !self.in_test
                && (path_str == "Rc::new"
                    || path_str == "std::rc::Rc::new"
                    || path_str == "Rc::clone"
                    || path_str == "std::rc::Rc::clone")
            {
                self.emit(
                    "no-rc-in-async",
                    expr_path.span(),
                    format!(
                        "`{path_str}` produces a `!Send` value inside an async context; use `Arc`."
                    ),
                );
            }

            if self.in_async
                && !self.in_test
                && (matches_path_tail(&path_str, "thread::sleep")
                    || path_str == "sleep"
                    || path_str.starts_with("std::fs::")
                    || (!path_str.starts_with("tokio::")
                        && (matches_path_tail(&path_str, "TcpStream::connect")
                            || matches_path_tail(&path_str, "TcpListener::bind")
                            || matches_path_tail(&path_str, "UdpSocket::bind")))
                    || matches_path_tail(&path_str, "io::stdin"))
            {
                self.emit(
                    "no-blocking-in-async",
                    expr_path.span(),
                    format!("Blocking call `{path_str}` inside an `async` context."),
                );
            }

            if (path_str.ends_with("unbounded_channel") || path_str == "mpsc::unbounded")
                && !self.in_test
            {
                self.emit(
                    "no-unbounded-channel",
                    expr_path.span(),
                    format!("Unbounded channel `{path_str}` lacks backpressure."),
                );
            }

            if self.loop_depth > 0 && path_str.ends_with("Regex::new") && !self.in_test {
                self.emit(
                    "no-regex-in-loop",
                    expr_path.span(),
                    "`Regex::new` compiled inside a loop; hoist with `LazyLock`.".to_string(),
                );
            }

            if (path_str.contains("sqlx::query")
                || path_str.ends_with("raw_sql")
                || matches_path_tail(&path_str, "diesel::sql_query"))
                && node.args.iter().any(|a| {
                    is_tainted_expr(
                        a,
                        &self.tainted_vars,
                        &self.pub_fn_params,
                        &self.tainted_return_fns,
                    )
                })
            {
                self.emit(
                    "no-sql-format-injection",
                    expr_path.span(),
                    "SQL query built with `format!()` risks SQL injection.".to_string(),
                );
            }

            if matches_path_tail(&path_str, "MaybeUninit::assume_init")
                && !self.in_test
                && !self.has_safety_comment_above(expr_path.span().start().line)
            {
                self.emit(
                    "no-assume-init",
                    expr_path.span(),
                    "`MaybeUninit::assume_init` requires a substantive `// SAFETY:` initialization proof."
                        .to_string(),
                );
            }

            if (matches_path_tail(&path_str, "fs::read")
                || matches_path_tail(&path_str, "fs::read_to_string")
                || matches_path_tail(&path_str, "fs::write")
                || matches_path_tail(&path_str, "File::open")
                || matches_path_tail(&path_str, "Path::new"))
                && !self.in_test
            {
                if let Some(arg) = node.args.first() {
                    if let Some(component) = extract_joined_component_expr(arg) {
                        if is_unsanitized_join_component(
                            component,
                            &self.tainted_vars,
                            &self.sanitized_vars,
                            &self.pub_fn_params,
                        ) {
                            self.emit_with_severity(
                                "no-path-traversal",
                                expr_path.span(),
                                format!(
                                    "`{path_str}` joins an unsanitized path component; sanitize or verify `starts_with(base)`."
                                ),
                                Some(rust_nurse_core::Severity::Warning),
                            );
                        }
                    } else if is_sanitized_ident_expr(arg, &self.sanitized_vars) {
                        // Validated earlier via sanitization or `starts_with(base)` guard.
                    } else if is_tainted_expr(
                        arg,
                        &self.tainted_vars,
                        &std::collections::HashSet::new(),
                        &self.tainted_return_fns,
                    ) {
                        self.emit(
                            "no-path-traversal",
                            expr_path.span(),
                            format!(
                                "`{path_str}` called with formatted path; validate against base directory."
                            ),
                        );
                    } else if self.ctx.is_lib_crate && is_direct_pub_param(arg, &self.pub_fn_params)
                    {
                        self.emit_with_severity(
                            "no-path-traversal",
                            expr_path.span(),
                            format!(
                                "`{path_str}` called with unvalidated public string parameter; validate against base directory."
                            ),
                            Some(rust_nurse_core::Severity::Warning),
                        );
                    }
                }
            }

            if (matches_path_tail(&path_str, "reqwest::get")
                || matches_path_tail(&path_str, "reqwest::blocking::get"))
                && !self.in_test
            {
                if let Some(arg) = node.args.first() {
                    if is_tainted_expr(
                        arg,
                        &self.tainted_vars,
                        &std::collections::HashSet::new(),
                        &self.tainted_return_fns,
                    ) {
                        self.emit(
                            "no-ssrf-format-url",
                            expr_path.span(),
                            format!(
                                "`{path_str}` called with dynamically formatted URL (SSRF risk)."
                            ),
                        );
                    } else if self.ctx.is_lib_crate && is_direct_pub_param(arg, &self.pub_fn_params)
                    {
                        self.emit_with_severity(
                            "no-ssrf-format-url",
                            expr_path.span(),
                            format!("`{path_str}` called with unvalidated public string parameter (SSRF risk)."),
                            Some(rust_nurse_core::Severity::Warning),
                        );
                    }
                }
            }
        }

        visit::visit_expr_call(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        // Detect discarded `tokio::spawn(...)` / `task::spawn(...)` expression statements
        if let Stmt::Expr(Expr::Call(call), Some(_)) = node {
            if let Expr::Path(expr_path) = &*call.func {
                let path_str = self.resolve_path(&expr_path.path);
                if (path_str == "tokio::spawn" || path_str == "tokio::task::spawn") && !self.in_test
                {
                    self.emit(
                        "no-spawn-without-handle",
                        expr_path.span(),
                        "`tokio::spawn` JoinHandle discarded; panics and errors will be silent."
                            .to_string(),
                    );
                }
            }
        }
        visit::visit_stmt(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast StmtMacro) {
        self.check_macro(&node.mac);
        visit::visit_stmt_macro(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.check_macro(&node.mac);
        visit::visit_expr_macro(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        if !self.in_test && is_numeric_type(&node.ty) && !matches!(&*node.expr, Expr::Lit(_)) {
            // Only flag casts that can actually lose information: when the
            // source width is known and fits in the target, the cast is a
            // lossless widening (e.g. `u32 as u64`) and must not be flagged.
            let source_width = self.expr_int_width(&node.expr);
            let target_width = int_type_width(&node.ty);
            let lossy = match (source_width, target_width) {
                (Some(s), Some(t)) => s > t,
                _ => true,
            };
            if lossy {
                self.emit(
                    "no-lossy-as-cast",
                    node.as_token.span,
                    "Numeric `as` cast may silently truncate or wrap; consider `TryFrom`."
                        .to_string(),
                );
            }
        }
        visit::visit_expr_cast(self, node);
    }

    fn visit_expr_block(&mut self, node: &'ast ExprBlock) {
        visit::visit_expr_block(self, node);
    }
}

impl<'a, 'b> RuleVisitor<'a, 'b> {
    fn check_macro(&mut self, mac: &Macro) {
        let name = path_to_string(&mac.path);
        let tokens_str = mac.tokens.to_string();

        if !self.in_test {
            if name == "todo" || name == "unimplemented" {
                self.emit(
                    "no-todo-unimplemented",
                    mac.path.span(),
                    format!("`{name}!()` will panic at runtime."),
                );
            } else if name == "panic" && self.ctx.is_lib_crate {
                self.emit(
                    "no-panic-in-lib",
                    mac.path.span(),
                    "`panic!()` used inside a library crate; return `Result` instead.".to_string(),
                );
            } else if name == "dbg" {
                self.emit(
                    "no-dbg-macro",
                    mac.path.span(),
                    "Leftover `dbg!()` macro found.".to_string(),
                );
            }
        }

        if !self.in_test
            && self.ctx.is_lib_crate
            && (name == "assert" || name == "assert_eq" || name == "assert_ne")
        {
            self.emit(
                "no-assert-in-lib",
                mac.path.span(),
                format!("`{name}!()` panics in release builds inside callers' processes."),
            );
        }

        if !self.in_test
            && name == "assert"
            && (tokens_str.contains(" == ") || tokens_str.contains(" != "))
            && !tokens_str.contains("&&")
            && !tokens_str.contains("||")
        {
            self.emit(
                "no-bool-assert-comparison",
                mac.path.span(),
                "Use `assert_eq!` / `assert_ne!` instead of `assert!(a == b)`.".to_string(),
            );
        }

        if (name == "format"
            || name == "println"
            || name == "eprintln"
            || name == "write"
            || name == "writeln")
            && !self.in_test
            && tokens_str.contains(". to_string ()")
        {
            self.emit(
                "no-to-string-in-format",
                mac.path.span(),
                format!("Redundant `.to_string()` inside `{name}!()`; pass the value directly."),
            );
        }

        if (name.starts_with("tracing::") || name.starts_with("log::"))
            && tokens_str.contains("format !")
        {
            self.emit(
                "no-format-in-log",
                mac.path.span(),
                format!("Eager `format!()` inside `{name}!()`; pass format args directly."),
            );
        }

        // Build-then-use detection: a SQL query or outbound URL assembled with
        // `format!()` from user-controlled values, even before it reaches the
        // query/HTTP API. Warning level because the sink is not confirmed here.
        if name == "format" && !self.in_test {
            if let Ok(args) =
                Punctuated::<Expr, Token![,]>::parse_terminated.parse2(mac.tokens.clone())
            {
                let literal_text = match args.first() {
                    Some(Expr::Lit(el)) => match &el.lit {
                        Lit::Str(ls) => ls.value(),
                        _ => String::new(),
                    },
                    _ => String::new(),
                };
                let args_tainted = args.iter().skip(1).any(|a| {
                    is_tainted_expr(
                        a,
                        &self.tainted_vars,
                        &self.pub_fn_params,
                        &self.tainted_return_fns,
                    )
                }) || {
                    // Inline-captured placeholders (`format!("{user}")`) carry
                    // taint too, even with no positional arguments.
                    extract_format_placeholders(&literal_text).iter().any(|p| {
                        self.tainted_vars.contains(p)
                            || self.pub_fn_params.contains(p)
                            || self.tainted_return_fns.contains(p)
                    })
                };
                if args_tainted && !literal_text.is_empty() {
                    if sql_keyword_hit(&literal_text) {
                        self.emit_with_severity(
                            "no-sql-format-injection",
                            mac.path.span(),
                            "SQL query string built with `format!()` from user-controlled values; use parameterized bindings."
                                .to_string(),
                            Some(rust_nurse_core::Severity::Warning),
                        );
                    } else if http_url_literal(&literal_text) {
                        self.emit_with_severity(
                            "no-ssrf-format-url",
                            mac.path.span(),
                            "Outbound URL built with `format!()` from user-controlled values; validate scheme/host before requesting."
                                .to_string(),
                            Some(rust_nurse_core::Severity::Warning),
                        );
                    }
                }
            }
        }

        // Traverse AST expressions inside macro arguments (e.g. `println!("{}", v.unwrap())`)
        if let Ok(args) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(mac.tokens.clone())
        {
            for expr in &args {
                visit::visit_expr(self, expr);
            }
        }
    }
}

fn has_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = path_to_string(attr.path());
        if path == "test" || path.ends_with("::test") {
            return true;
        }
        if path == "cfg" {
            if let syn::Meta::List(list) = &attr.meta {
                return list.tokens.to_string().contains("test");
            }
        }
        false
    })
}

fn path_to_string(path: &Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn is_collect_vec_call(expr: &Expr) -> bool {
    if let Expr::MethodCall(call) = expr {
        if call.method == "collect" {
            if let Some(turbo) = &call.turbofish {
                let ts = turbo
                    .args
                    .iter()
                    .map(quote_like)
                    .collect::<Vec<_>>()
                    .join(",");
                return ts.contains("Vec");
            }
            return true;
        }
    }
    false
}

fn quote_like(arg: &syn::GenericArgument) -> String {
    match arg {
        syn::GenericArgument::Type(Type::Path(tp)) => path_to_string(&tp.path),
        _ => String::new(),
    }
}

fn contains_format_macro(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(m) => path_to_string(&m.mac.path) == "format",
        Expr::Reference(r) => contains_format_macro(&r.expr),
        _ => false,
    }
}

fn is_numeric_type(ty: &Type) -> bool {
    if let Type::Path(tp) = ty {
        let s = path_to_string(&tp.path);
        return matches!(
            s.as_str(),
            "u8" | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
        );
    }
    false
}

fn collect_int_params(sig: &syn::Signature) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_ty) = input {
            if let Some(width) = int_type_width(&pat_ty.ty) {
                if let Some(ident) = extract_pat_ident(&pat_ty.pat) {
                    out.insert(ident, width);
                }
            }
        }
    }
    out
}

fn pat_int_width(pat: &Pat) -> Option<u32> {
    if let Pat::Type(pt) = pat {
        return int_type_width(&pt.ty);
    }
    None
}

fn int_suffix_width(suffix: &str) -> Option<u32> {
    match suffix {
        "u8" | "i8" => Some(8),
        "u16" | "i16" => Some(16),
        "u32" | "i32" => Some(32),
        "u64" | "i64" | "usize" | "isize" => Some(64),
        "u128" | "i128" => Some(128),
        _ => None,
    }
}

impl<'a, 'b> RuleVisitor<'a, 'b> {
    /// Best-effort integer bit width of an expression, used by the
    /// `no-lossy-as-cast` rule to distinguish lossless widening casts from
    /// truncating ones.
    fn expr_int_width(&self, expr: &Expr) -> Option<u32> {
        match expr {
            Expr::Lit(ExprLit {
                lit: Lit::Int(li), ..
            }) => int_suffix_width(li.suffix()),
            Expr::Path(p) if p.path.get_ident().is_some() => self
                .int_vars
                .get(&p.path.get_ident().unwrap().to_string())
                .copied(),
            Expr::MethodCall(m) => {
                // `len`/`count`/`capacity` return `usize`.
                match m.method.to_string().as_str() {
                    "len" | "count" | "capacity" => Some(64),
                    _ => None,
                }
            }
            Expr::Cast(c) => int_type_width(&c.ty),
            Expr::Paren(e) => self.expr_int_width(&e.expr),
            Expr::Group(e) => self.expr_int_width(&e.expr),
            Expr::Reference(e) => self.expr_int_width(&e.expr),
            Expr::Unary(e) => self.expr_int_width(&e.expr),
            Expr::Binary(b) => self
                .expr_int_width(&b.left)
                .or_else(|| self.expr_int_width(&b.right)),
            _ => None,
        }
    }
}

fn is_err_wildcard_pat(pat: &Pat) -> bool {
    if let Pat::TupleStruct(ts) = pat {
        let name = path_to_string(&ts.path);
        if name == "Err" {
            return ts
                .elems
                .iter()
                .all(|e| matches!(e, Pat::Wild(_) | Pat::Rest(_)));
        }
    }
    false
}

fn is_empty_block_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Block(b) => b.block.stmts.is_empty(),
        Expr::Tuple(t) => t.elems.is_empty(),
        _ => false,
    }
}

fn is_float_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Lit(ExprLit {
            lit: Lit::Float(_),
            ..
        })
    )
}

/// Collects identifier-like text from a receiver expression (paths, method
/// names, field members, call functions) so HTTP-client receivers such as
/// `reqwest::Client::new()`, `self.client`, or `http` can be recognized.
fn collect_receiver_idents(expr: &Expr, out: &mut String) {
    match expr {
        Expr::Path(p) => {
            for seg in &p.path.segments {
                out.push_str(&seg.ident.to_string());
                out.push(' ');
            }
        }
        Expr::Call(c) => collect_receiver_idents(&c.func, out),
        Expr::MethodCall(m) => {
            out.push_str(&m.method.to_string());
            out.push(' ');
            collect_receiver_idents(&m.receiver, out);
        }
        Expr::Field(f) => {
            if let Member::Named(ident) = &f.member {
                out.push_str(&ident.to_string());
                out.push(' ');
            }
            collect_receiver_idents(&f.base, out);
        }
        Expr::Paren(e) => collect_receiver_idents(&e.expr, out),
        Expr::Group(e) => collect_receiver_idents(&e.expr, out),
        Expr::Unary(e) => collect_receiver_idents(&e.expr, out),
        Expr::Reference(e) => collect_receiver_idents(&e.expr, out),
        Expr::Try(e) => collect_receiver_idents(&e.expr, out),
        Expr::Await(e) => collect_receiver_idents(&e.base, out),
        Expr::Index(e) => collect_receiver_idents(&e.expr, out),
        Expr::Macro(m) => {
            out.push_str(&path_to_string(&m.mac.path));
            out.push(' ');
        }
        _ => {}
    }
}

/// True when the `.get/.post/.put/.delete` receiver plausibly refers to an
/// HTTP client. Prevents `HashMap::get(key)`-style false positives.
fn is_http_client_receiver(expr: &Expr) -> bool {
    const HTTP_HINTS: [&str; 8] = [
        "reqwest", "client", "http", "ureq", "hyper", "surf", "isahc", "awc",
    ];
    let mut text = String::new();
    collect_receiver_idents(expr, &mut text);
    let lower = text.to_ascii_lowercase();
    HTTP_HINTS.iter().any(|h| lower.contains(h))
}

/// Stricter variant: the receiver must name a known HTTP crate/type. Used for
/// the "unvalidated public parameter" warning so that ordinary types that
/// merely contain the substring "client" (KV stores, caches) are not
/// accused of SSRF.
fn is_strict_http_client_receiver(expr: &Expr) -> bool {
    const STRICT_HINTS: [&str; 6] = ["reqwest", "ureq", "hyper", "surf", "isahc", "awc"];
    let mut text = String::new();
    collect_receiver_idents(expr, &mut text);
    let lower = text.to_ascii_lowercase();
    STRICT_HINTS.iter().any(|h| lower.contains(h))
}

/// First identifier of a use tree root (`use md5::Md5` -> `md5`).
fn use_tree_root_ident(tree: &UseTree) -> Option<String> {
    match tree {
        UseTree::Path(p) => Some(p.ident.to_string()),
        UseTree::Name(n) => Some(n.ident.to_string()),
        UseTree::Rename(r) => Some(r.ident.to_string()),
        UseTree::Glob(_) => None,
        UseTree::Group(g) => g.items.iter().find_map(use_tree_root_ident),
    }
}

/// True when a format literal looks like a SQL query (SELECT...FROM,
/// INSERT INTO, DELETE FROM, UPDATE...SET) with word boundaries.
fn sql_keyword_hit(sql: &str) -> bool {
    static SQL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?is)\bSELECT\b.{0,300}?\bFROM\b|\bINSERT\s+INTO\b|\bDELETE\s+FROM\b|\bUPDATE\b.{0,150}?\bSET\b",
        )
        .expect("valid sql keyword regex")
    });
    SQL_RE.is_match(sql)
}

/// True when a format literal is an http(s) URL.
fn http_url_literal(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("http://") || lower.contains("https://")
}

fn is_eager_alloc_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(m) => path_to_string(&m.mac.path) == "format",
        Expr::Call(c) => {
            if let Expr::Path(p) = &*c.func {
                let s = path_to_string(&p.path);
                // Zero-arg `::new()` constructors (`String::new`, `Vec::new`,
                // `HashMap::new`, ...) do not allocate and are const-evaluable
                // idioms; flagging them as "eager" is noise.
                if c.args.is_empty() && s.ends_with("::new") {
                    return false;
                }
                return s == "String::from";
            }
            false
        }
        Expr::MethodCall(m) => m.method == "to_string" || m.method == "to_owned",
        _ => false,
    }
}

fn is_shell_command_chain(expr: &Expr) -> bool {
    match expr {
        Expr::Call(c) => {
            if let Expr::Path(p) = &*c.func {
                let s = path_to_string(&p.path);
                if s == "Command::new" || s == "std::process::Command::new" {
                    if let Some(Expr::Lit(ExprLit {
                        lit: Lit::Str(ls), ..
                    })) = c.args.first()
                    {
                        let v = ls.value();
                        return v == "sh" || v == "bash" || v == "cmd" || v == "powershell";
                    }
                }
            }
            false
        }
        Expr::MethodCall(m) => is_shell_command_chain(&m.receiver),
        _ => false,
    }
}

fn collect_manual_debug_types(file: &syn::File) -> HashSet<String> {
    let mut set = HashSet::new();
    for item in &file.items {
        if let Item::Impl(imp) = item {
            if let Some((_, trait_path, _)) = &imp.trait_ {
                let tname = path_to_string(trait_path);
                if tname == "Debug" || tname.ends_with("::Debug") {
                    if let Type::Path(tp) = &*imp.self_ty {
                        if let Some(seg) = tp.path.segments.last() {
                            set.insert(seg.ident.to_string());
                        }
                    }
                }
            }
        }
    }
    set
}

fn is_global_allow_warnings(attr: &Attribute) -> bool {
    if !matches!(attr.style, syn::AttrStyle::Inner(_)) || !attr.path().is_ident("allow") {
        return false;
    }
    if let syn::Meta::List(list) = &attr.meta {
        let s = list.tokens.to_string();
        return s.contains("warnings") || s.contains("clippy :: all");
    }
    false
}

fn use_tree_has_glob(tree: &UseTree) -> bool {
    match tree {
        UseTree::Glob(_) => true,
        UseTree::Path(p) => use_tree_has_glob(&p.tree),
        UseTree::Group(g) => g.items.iter().any(use_tree_has_glob),
        _ => false,
    }
}

fn has_derive_debug(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        if let syn::Meta::List(list) = &attr.meta {
            return list
                .tokens
                .to_string()
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|tok| tok == "Debug");
        }
        false
    })
}

fn is_map_method_call(expr: &Expr) -> bool {
    matches!(expr, Expr::MethodCall(call) if call.method == "map")
}

fn is_lock_guard_expr(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(call) => {
            let m = call.method.to_string();
            if m == "lock" {
                // `.lock()` is the guard-returning method on Mutex/RwLock.
                return true;
            }
            if m == "read" || m == "write" {
                // `read`/`write` are far more often I/O (`stream.read(buf)`,
                // `file.write(buf)`); only treat them as lock guards when the
                // receiver names something lock-like.
                let mut text = String::new();
                collect_receiver_idents(&call.receiver, &mut text);
                let lower = text.to_ascii_lowercase();
                return ["mutex", "lock", "rwlock", "parking_lot"]
                    .iter()
                    .any(|h| lower.contains(h));
            }
            if m == "unwrap" || m == "expect" {
                return is_lock_guard_expr(&call.receiver);
            }
            false
        }
        _ => false,
    }
}

fn is_chars_count_call(expr: &Expr) -> bool {
    if let Expr::MethodCall(c1) = expr {
        if c1.method == "count" {
            if let Expr::MethodCall(c2) = &*c1.receiver {
                return c2.method == "chars";
            }
        }
    }
    false
}

fn is_zero_int_literal(expr: &Expr) -> bool {
    if let Expr::Lit(ExprLit {
        lit: Lit::Int(li), ..
    }) = expr
    {
        return li.base10_digits() == "0";
    }
    false
}

fn is_temp_dir_call(expr: &Expr) -> bool {
    if let Expr::Call(c) = expr {
        if let Expr::Path(p) = &*c.func {
            let s = path_to_string(&p.path);
            return s == "std::env::temp_dir" || s == "env::temp_dir";
        }
    }
    false
}

fn is_substantive_safety_comment(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let Some(pos) = upper.find("SAFETY:") else {
        return false;
    };
    let rest = line[pos + "SAFETY:".len()..].trim();
    if rest.len() < 15 {
        return false;
    }
    let lower = rest.to_ascii_lowercase();
    let trivial = [
        "trust me",
        "it works",
        "todo",
        "fixme",
        "because i said so",
        "safe enough",
        "should be fine",
    ];
    if trivial.iter().any(|t| lower == *t || lower.starts_with(t)) {
        return false;
    }
    rest.split_whitespace().count() >= 3
}

fn collect_use_aliases(tree: &UseTree, prefix: String, out: &mut HashMap<String, String>) {
    match tree {
        UseTree::Path(p) => {
            let next = if prefix.is_empty() {
                p.ident.to_string()
            } else {
                format!("{prefix}::{}", p.ident)
            };
            collect_use_aliases(&p.tree, next, out);
        }
        UseTree::Name(n) => {
            if !prefix.is_empty() {
                let ident = n.ident.to_string();
                if ident != "self" {
                    out.insert(ident.clone(), format!("{prefix}::{ident}"));
                }
            }
        }
        UseTree::Rename(r) => {
            let target = if prefix.is_empty() {
                r.ident.to_string()
            } else {
                format!("{prefix}::{}", r.ident)
            };
            out.insert(r.rename.to_string(), target);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_aliases(item, prefix.clone(), out);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn extract_pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => extract_pat_ident(&pt.pat),
        _ => None,
    }
}

fn is_tainted_or_format(expr: &Expr, tainted_vars: &HashSet<String>) -> bool {
    match expr {
        Expr::Macro(m) => path_to_string(&m.mac.path) == "format",
        Expr::Reference(r) => is_tainted_or_format(&r.expr, tainted_vars),
        Expr::Path(p) => {
            p.path.segments.len() == 1
                && tainted_vars.contains(&p.path.segments[0].ident.to_string())
        }
        Expr::Binary(b) => {
            is_tainted_or_format(&b.left, tainted_vars)
                || is_tainted_or_format(&b.right, tainted_vars)
        }
        Expr::Call(c) => c.args.iter().any(|a| is_tainted_or_format(a, tainted_vars)),
        Expr::MethodCall(m) => {
            is_tainted_or_format(&m.receiver, tainted_vars)
                || m.args.iter().any(|a| is_tainted_or_format(a, tainted_vars))
        }
        _ => false,
    }
}

fn is_dropped_future_expr(expr: &Expr, resolve: &dyn Fn(&Path) -> String) -> bool {
    match expr {
        Expr::Async(_) => true,
        Expr::Call(c) => {
            if let Expr::Path(p) = &*c.func {
                let s = resolve(&p.path);
                return s == "tokio::spawn" || s == "tokio::task::spawn";
            }
            false
        }
        _ => false,
    }
}

fn extract_joined_component_expr(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::Reference(r) => extract_joined_component_expr(&r.expr),
        Expr::MethodCall(mc) if mc.method == "join" => mc.args.first(),
        _ => None,
    }
}

fn is_sanitized_path_expr(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            m == "replace"
                || m == "file_name"
                || m.contains("sanitize")
                || (m == "collect" && is_alnum_filter_chain(&mc.receiver))
                || is_sanitized_path_expr(&mc.receiver)
        }
        Expr::Call(c) => {
            if let Expr::Path(p) = &*c.func {
                let s = path_to_string(&p.path);
                return s.contains("sanitize") || s.ends_with("file_name");
            }
            false
        }
        _ => false,
    }
}

fn is_alnum_filter_chain(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(mc) => {
            if mc.method == "filter" {
                let has_alnum_check = mc.args.iter().any(|arg| {
                    if let Expr::Closure(cl) = arg {
                        let mut names = Vec::new();
                        collect_all_idents(&cl.body, &mut names);
                        names
                            .iter()
                            .any(|n| n == "is_ascii_alphanumeric" || n == "is_alphanumeric")
                    } else {
                        false
                    }
                });
                if has_alnum_check {
                    return true;
                }
            }
            is_alnum_filter_chain(&mc.receiver)
        }
        _ => false,
    }
}

fn collect_all_idents(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::MethodCall(mc) => {
            out.push(mc.method.to_string());
            collect_all_idents(&mc.receiver, out);
            for arg in &mc.args {
                collect_all_idents(arg, out);
            }
        }
        Expr::Binary(b) => {
            collect_all_idents(&b.left, out);
            collect_all_idents(&b.right, out);
        }
        Expr::Call(c) => {
            collect_all_idents(&c.func, out);
            for arg in &c.args {
                collect_all_idents(arg, out);
            }
        }
        Expr::Reference(r) => collect_all_idents(&r.expr, out),
        Expr::Paren(p) => collect_all_idents(&p.expr, out),
        Expr::Group(g) => collect_all_idents(&g.expr, out),
        Expr::Path(p) => {
            if let Some(last) = p.path.segments.last() {
                out.push(last.ident.to_string());
            }
        }
        _ => {}
    }
}

fn is_sanitized_ident_expr(expr: &Expr, sanitized_vars: &HashSet<String>) -> bool {
    match expr {
        Expr::Reference(r) => is_sanitized_ident_expr(&r.expr, sanitized_vars),
        Expr::Path(p) if p.path.segments.len() == 1 => {
            sanitized_vars.contains(&p.path.segments[0].ident.to_string())
        }
        _ => false,
    }
}

fn extract_negated_starts_with_ident(cond: &Expr) -> Option<String> {
    if let Expr::Unary(u) = cond {
        if matches!(u.op, syn::UnOp::Not(_)) {
            if let Expr::MethodCall(mc) = &*u.expr {
                if mc.method == "starts_with" {
                    if let Expr::Path(p) = &*mc.receiver {
                        if p.path.segments.len() == 1 {
                            return Some(p.path.segments[0].ident.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn block_always_exits(block: &Block) -> bool {
    let Some(last) = block.stmts.last() else {
        return false;
    };
    match last {
        Stmt::Expr(expr, _) => expr_exits(expr),
        Stmt::Macro(sm) => {
            let p = path_to_string(&sm.mac.path);
            p.ends_with("bail") || p.ends_with("panic") || p == "unreachable"
        }
        _ => false,
    }
}

fn expr_exits(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(m) => {
            let p = path_to_string(&m.mac.path);
            p.ends_with("bail") || p.ends_with("panic") || p == "unreachable"
        }
        _ => false,
    }
}

fn is_unsanitized_join_component(
    component: &Expr,
    tainted_vars: &HashSet<String>,
    sanitized_vars: &HashSet<String>,
    pub_params: &HashSet<String>,
) -> bool {
    match component {
        Expr::Lit(_) => false,
        Expr::Reference(r) => {
            is_unsanitized_join_component(&r.expr, tainted_vars, sanitized_vars, pub_params)
        }
        Expr::Path(p) if p.path.segments.len() == 1 => {
            let ident = p.path.segments[0].ident.to_string();
            if sanitized_vars.contains(&ident) || ident.starts_with("safe_") {
                return false;
            }
            tainted_vars.contains(&ident) || pub_params.contains(&ident)
        }
        Expr::Macro(m) if path_to_string(&m.mac.path) == "format" => {
            let tokens = m.mac.tokens.to_string();
            // Extract identifiers from format! tokens; if any is sanitized/safe_*, allow;
            // if any matches a tainted/pub param (or non-literal ident not sanitized), flag.
            let mut has_unsanitized_ident = false;
            let mut saw_any_ident = false;
            // Skip the format string literal (first token before ',' or end)
            let after_fmt = tokens.split_once(',').map(|(_, rest)| rest).unwrap_or("");
            for tok in after_fmt.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if tok.is_empty() || tok.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    continue;
                }
                saw_any_ident = true;
                if sanitized_vars.contains(tok) || tok.starts_with("safe_") {
                    continue;
                }
                if tainted_vars.contains(tok) || pub_params.contains(tok) || after_fmt.trim() == tok
                {
                    has_unsanitized_ident = true;
                }
            }
            // Also handle `{ident}` inside format string literal when no comma args exist
            if !saw_any_ident {
                let mut rest = tokens.as_str();
                while let Some(open) = rest.find('{') {
                    let after_open = &rest[open + 1..];
                    if let Some(close) = after_open.find('}') {
                        let inner = after_open[..close].split(':').next().unwrap_or("").trim();
                        if !inner.is_empty()
                            && inner.chars().all(|c| c.is_alphanumeric() || c == '_')
                            && !sanitized_vars.contains(inner)
                            && !inner.starts_with("safe_")
                        {
                            has_unsanitized_ident = true;
                        }
                        rest = &after_open[close + 1..];
                    } else {
                        break;
                    }
                }
            }
            has_unsanitized_ident
        }
        _ => false,
    }
}

fn collect_pub_string_params(sig: &syn::Signature) -> HashSet<String> {
    let mut out = HashSet::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_ty) = input {
            if is_string_like_type(&pat_ty.ty) {
                if let Some(ident) = extract_pat_ident(&pat_ty.pat) {
                    out.insert(ident);
                }
            }
        }
    }
    out
}

fn is_string_like_type(ty: &Type) -> bool {
    match ty {
        Type::Reference(tr) => is_string_like_type(&tr.elem),
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "str" || seg.ident == "String"),
        _ => false,
    }
}

fn is_direct_pub_param(expr: &Expr, pub_params: &HashSet<String>) -> bool {
    match expr {
        Expr::Reference(r) => is_direct_pub_param(&r.expr, pub_params),
        Expr::Path(p) => {
            p.path.segments.len() == 1 && pub_params.contains(&p.path.segments[0].ident.to_string())
        }
        _ => false,
    }
}

fn matches_path_tail(resolved: &str, tail: &str) -> bool {
    resolved == tail || resolved.ends_with(&format!("::{tail}"))
}

/// Collects functions that plausibly return user-influenced strings: a
/// function whose string-like parameters flow into a `format!` call, a
/// `.to_string()`/`.to_owned()` on the parameter, or a string concatenation
/// involving the parameter. Call sites of such functions are treated as
/// tainted by the injection rules.
fn collect_tainted_return_fns(file: &syn::File) -> HashSet<String> {
    let mut set = HashSet::new();
    for item in &file.items {
        if let Item::Fn(f) = item {
            let params: HashSet<String> = f
                .sig
                .inputs
                .iter()
                .filter_map(|input| match input {
                    syn::FnArg::Typed(pt) if is_string_like_type(&pt.ty) => {
                        extract_pat_ident(&pt.pat)
                    }
                    _ => None,
                })
                .collect();
            if params.is_empty() {
                continue;
            }
            if body_formats_string_params(&f.block, &params) {
                set.insert(f.sig.ident.to_string());
            }
        }
    }
    set
}

/// Extracts named placeholders (`{user}`, `{page:>3}`) from a format string
/// literal; unnamed `{}` and escaped `{{`/`}}` are ignored.
fn extract_format_placeholders(literal: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = literal;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        if let Some(escaped) = after.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let Some(close) = after.find('}') else {
            break;
        };
        let inner = after[..close].split(':').next().unwrap_or("").trim();
        if !inner.is_empty()
            && inner.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !inner.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            out.push(inner.to_string());
        }
        rest = &after[close + 1..];
    }
    out
}

fn contains_ident_word(tokens: &str, ident: &str) -> bool {
    tokens
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|t| t == ident)
}

fn body_formats_string_params(block: &Block, params: &HashSet<String>) -> bool {
    struct ParamFlow<'a> {
        params: &'a HashSet<String>,
        found: bool,
    }

    impl<'ast, 'a> Visit<'ast> for ParamFlow<'a> {
        fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
            if path_to_string(&node.mac.path) == "format" {
                let tokens = node.mac.tokens.to_string();
                if self.params.iter().any(|p| contains_ident_word(&tokens, p)) {
                    self.found = true;
                }
            }
            visit::visit_expr_macro(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            let m = node.method.to_string();
            if (m == "to_string" || m == "to_owned")
                && matches!(&*node.receiver, Expr::Path(p) if p.path.get_ident().is_some()
                    && self.params.contains(&p.path.get_ident().unwrap().to_string()))
            {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
            if matches!(node.op, BinOp::Add(_)) {
                for e in [&node.left, &node.right] {
                    if let Expr::Path(p) = &**e {
                        if let Some(id) = p.path.get_ident() {
                            if self.params.contains(&id.to_string()) {
                                self.found = true;
                            }
                        }
                    }
                }
            }
            visit::visit_expr_binary(self, node);
        }
    }

    let mut w = ParamFlow {
        params,
        found: false,
    };
    w.visit_block(block);
    w.found
}

fn collect_float_params(sig: &syn::Signature) -> HashSet<String> {
    let mut out = HashSet::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_ty) = input {
            if is_float_type(&pat_ty.ty) {
                if let Some(ident) = extract_pat_ident(&pat_ty.pat) {
                    out.insert(ident);
                }
            }
        }
    }
    out
}

fn is_float_type(ty: &Type) -> bool {
    match ty {
        Type::Reference(tr) => is_float_type(&tr.elem),
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "f32" || seg.ident == "f64"),
        _ => false,
    }
}

fn is_float_pat_type(pat: &Pat) -> bool {
    if let Pat::Type(pt) = pat {
        return is_float_type(&pt.ty);
    }
    false
}

fn is_float_expr(expr: &Expr, float_vars: &HashSet<String>) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Float(_), ..
        }) => true,
        Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|id| float_vars.contains(&id.to_string())),
        Expr::Reference(r) => is_float_expr(&r.expr, float_vars),
        _ => false,
    }
}

fn is_any_command_chain(expr: &Expr, resolve: &dyn Fn(&Path) -> String) -> bool {
    match expr {
        Expr::Call(c) => {
            if let Expr::Path(p) = &*c.func {
                let s = resolve(&p.path);
                return matches_path_tail(&s, "Command::new") && !s.starts_with("tokio::");
            }
            false
        }
        Expr::MethodCall(m) => is_any_command_chain(&m.receiver, resolve),
        _ => false,
    }
}

fn is_tainted_expr(
    expr: &Expr,
    tainted_vars: &HashSet<String>,
    pub_params: &HashSet<String>,
    tainted_return_fns: &HashSet<String>,
) -> bool {
    if is_tainted_or_format(expr, tainted_vars) || is_direct_pub_param(expr, pub_params) {
        return true;
    }
    match expr {
        Expr::Reference(r) => {
            is_tainted_expr(&r.expr, tainted_vars, pub_params, tainted_return_fns)
        }
        Expr::Binary(b) => {
            is_tainted_expr(&b.left, tainted_vars, pub_params, tainted_return_fns)
                || is_tainted_expr(&b.right, tainted_vars, pub_params, tainted_return_fns)
        }
        Expr::Call(c) => {
            if let Expr::Path(p) = &*c.func {
                if let Some(last) = p.path.segments.last() {
                    if tainted_return_fns.contains(&last.ident.to_string()) {
                        return true;
                    }
                }
            }
            c.args
                .iter()
                .any(|a| is_tainted_expr(a, tainted_vars, pub_params, tainted_return_fns))
        }
        Expr::MethodCall(m) => {
            is_tainted_expr(&m.receiver, tainted_vars, pub_params, tainted_return_fns)
                || m.args
                    .iter()
                    .any(|a| is_tainted_expr(a, tainted_vars, pub_params, tainted_return_fns))
        }
        _ => false,
    }
}
