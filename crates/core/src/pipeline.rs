use crate::brand::{INLINE_DISABLE_LINE, INLINE_DISABLE_NEXT_LINE};
use crate::config::{NurseConfig, RuleSeveritySetting};
use crate::project::classify_file_context;
use crate::types::{Category, Diagnostic, FileContext, Severity, SuppressedRuleCount};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

const TEST_NOISE_RULES: &[&str] = &[
    "no-unwrap-in-prod",
    "no-todo-unimplemented",
    "no-panic-in-lib",
    "no-dbg-macro",
    "no-println-in-lib",
    "no-clone-in-loop",
    "large-function",
];

pub struct DiagnosticPipeline {
    root_dir: String,
    config: NurseConfig,
    show_warnings: bool,
    respect_inline_disables: bool,
    ignored_rules: HashSet<String>,
    ignored_files: GlobSet,
    overrides: Vec<(GlobSet, HashSet<String>)>,
    test_noise_set: HashSet<&'static str>,
    suppressed_counts: BTreeMap<String, usize>,
    file_lines_cache: HashMap<String, Vec<String>>,
}

impl DiagnosticPipeline {
    pub fn new(
        root_dir: &Path,
        config: NurseConfig,
        show_warnings: bool,
        respect_inline_disables: bool,
    ) -> Self {
        let ignored_rules: HashSet<String> = config.ignore.rules.iter().cloned().collect();
        let ignored_files = compile_glob_set(&config.ignore.files);
        let overrides = config
            .ignore
            .overrides
            .iter()
            .map(|o| {
                let globs = compile_glob_set(&o.files);
                let rules: HashSet<String> = o.rules.iter().cloned().collect();
                (globs, rules)
            })
            .collect();

        Self {
            root_dir: root_dir.to_string_lossy().to_string(),
            config,
            show_warnings,
            respect_inline_disables,
            ignored_rules,
            ignored_files,
            overrides,
            test_noise_set: TEST_NOISE_RULES.iter().copied().collect(),
            suppressed_counts: BTreeMap::new(),
            file_lines_cache: HashMap::new(),
        }
    }

    pub fn process(&mut self, diagnostics: Vec<Diagnostic>) -> Vec<Diagnostic> {
        let mut out = Vec::with_capacity(diagnostics.len());
        for diag in diagnostics {
            if let Some(filtered) = self.apply(diag) {
                out.push(filtered);
            }
        }
        dedupe_and_sort(out)
    }

    pub fn apply(&mut self, mut diag: Diagnostic) -> Option<Diagnostic> {
        let normalized_path = diag.file_path.replace('\\', "/");

        if self.ignored_files.is_match(&normalized_path) {
            return None;
        }

        let file_context = diag
            .file_context
            .or_else(|| classify_file_context(&normalized_path));
        diag.file_context = file_context;

        // 1. Auto-suppress test/bench/example noise unless explicitly overridden
        if matches!(
            file_context,
            Some(FileContext::Test | FileContext::Bench | FileContext::Example)
        ) && self.test_noise_set.contains(diag.rule.as_str())
            && self.resolve_severity_override(&diag).is_none()
        {
            self.record_suppression(&diag.rule);
            return None;
        }

        // 2. Severity overrides (rules & categories)
        let explicit_override = self.resolve_severity_override(&diag);
        match explicit_override {
            Some(RuleSeveritySetting::Off) => {
                self.record_suppression(&diag.rule);
                return None;
            }
            Some(RuleSeveritySetting::Warn) => diag.severity = Severity::Warning,
            Some(RuleSeveritySetting::Error) => diag.severity = Severity::Error,
            None => {}
        }

        // 3. Global warning suppression (--no-warnings), unless rule explicitly opted in
        if !self.show_warnings
            && diag.severity == Severity::Warning
            && explicit_override != Some(RuleSeveritySetting::Warn)
        {
            return None;
        }

        // 4. Ignore rules & per-path overrides
        if self.ignored_rules.contains(&diag.rule)
            || self.ignored_rules.contains(&diag.full_rule_id())
        {
            self.record_suppression(&diag.rule);
            return None;
        }

        for (glob_set, rules) in &self.overrides {
            if glob_set.is_match(&normalized_path)
                && (rules.is_empty()
                    || rules.contains(&diag.rule)
                    || rules.contains(&diag.full_rule_id()))
            {
                self.record_suppression(&diag.rule);
                return None;
            }
        }

        // 5. Inline suppressions (`// rust-doctor-disable-next-line ...`)
        if self.respect_inline_disables && self.is_inline_suppressed(&diag) {
            self.record_suppression(&diag.rule);
            return None;
        }

        Some(diag)
    }

    pub fn summarize_suppressions(&self) -> Vec<SuppressedRuleCount> {
        self.suppressed_counts
            .iter()
            .map(|(rule, &count)| SuppressedRuleCount {
                rule: rule.clone(),
                count,
            })
            .collect()
    }

    fn resolve_severity_override(&self, diag: &Diagnostic) -> Option<RuleSeveritySetting> {
        if let Some(&setting) = self
            .config
            .rules
            .get(&diag.full_rule_id())
            .or_else(|| self.config.rules.get(&diag.rule))
        {
            return Some(setting);
        }

        for (cat_key, &setting) in &self.config.categories {
            if Category::from_str_insensitive(cat_key) == Some(diag.category) {
                return Some(setting);
            }
        }
        None
    }

    fn record_suppression(&mut self, rule: &str) {
        *self.suppressed_counts.entry(rule.to_string()).or_insert(0) += 1;
    }

    fn is_inline_suppressed(&mut self, diag: &Diagnostic) -> bool {
        if diag.line == 0 {
            return false;
        }
        let lines = self.get_or_load_lines(&diag.file_path);
        let line_idx = diag.line.saturating_sub(1);

        if let Some(current_line) = lines.get(line_idx) {
            if matches_disable_comment(current_line, INLINE_DISABLE_LINE, diag) {
                return true;
            }
        }
        if line_idx > 0 {
            if let Some(prev_line) = lines.get(line_idx - 1) {
                if matches_disable_comment(prev_line, INLINE_DISABLE_NEXT_LINE, diag) {
                    return true;
                }
            }
        }
        false
    }

    fn get_or_load_lines(&mut self, file_path: &str) -> &[String] {
        if !self.file_lines_cache.contains_key(file_path) {
            let full_path = Path::new(&self.root_dir).join(file_path);
            let lines = fs::read_to_string(&full_path)
                .or_else(|_| fs::read_to_string(file_path))
                .map(|content| content.lines().map(String::from).collect())
                .unwrap_or_default();
            self.file_lines_cache.insert(file_path.to_string(), lines);
        }
        self.file_lines_cache
            .get(file_path)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

fn matches_disable_comment(line: &str, directive: &str, diag: &Diagnostic) -> bool {
    let Some(pos) = line.find(directive) else {
        return false;
    };
    let rest = line[pos + directive.len()..].trim();
    if rest.is_empty() || rest.starts_with("--") {
        return true;
    }
    let rule_list = rest.split("--").next().unwrap_or(rest).trim();
    if rule_list.is_empty() {
        return true;
    }
    rule_list
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .any(|token| token == diag.rule || token == diag.full_rule_id())
}

fn compile_glob_set(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(glob) = Glob::new(pat) {
            builder.add(glob);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

pub fn dedupe_and_sort(mut diagnostics: Vec<Diagnostic>) -> Vec<Diagnostic> {
    diagnostics.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.plugin.cmp(&b.plugin))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.message.cmp(&b.message))
    });
    diagnostics.dedup_by(|a, b| {
        a.file_path == b.file_path
            && a.line == b.line
            && a.column == b.column
            && a.plugin == b.plugin
            && a.rule == b.rule
            && a.message == b.message
    });
    diagnostics
}
