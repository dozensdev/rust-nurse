use rust_nurse_core::{NurseConfig, ProjectInfo};
use rust_nurse_rules::ast_visitor::{AstScanContext, run_ast_rules};
use rust_nurse_rules::security_scan::scan_secrets_in_source;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

fn fuzz_project() -> ProjectInfo {
    ProjectInfo {
        root_dir: PathBuf::from("."),
        workspace_root: PathBuf::from("."),
        name: "fuzz".to_string(),
        is_workspace: false,
        rust_edition: "2024".to_string(),
        crates: vec![],
        capabilities: ["tokio", "async", "web", "reqwest", "lib", "bin"]
            .into_iter()
            .map(String::from)
            .collect::<BTreeSet<_>>(),
        source_file_count: 1,
        has_cargo_lock: true,
    }
}

fn generate_fuzz_corpus() -> Vec<String> {
    let mut programs = vec![
        String::new(),
        "// comment only\n".to_string(),
        "fn main() {}\n".to_string(),
        "invalid rust {{{{ @@@ !!!".to_string(),
        "pub struct S; impl S { pub async fn f(&self) { let _ = (1..10).map(|x| x).collect::<Vec<_>>().len(); } }".to_string(),
        "#[cfg(test)] mod tests { #[test] fn t() { Some(1).unwrap(); } }".to_string(),
        "macro_rules! m { ($x:expr) => { $x } } fn g() { m!(1 + 2); }".to_string(),
    ];

    // Deeply nested control flow (40 levels)
    let mut deep = String::from("fn deep(mut x: i32) {\n");
    for _ in 0..40 {
        deep.push_str("if x > 0 {\n");
    }
    deep.push_str("x += 1;\n");
    for _ in 0..40 {
        deep.push_str("}\n");
    }
    deep.push_str("}\n");
    programs.push(deep);

    // Wide function with 20 args and many statements
    let args: Vec<String> = (0..20).map(|i| format!("a{i}: i32")).collect();
    let mut wide = format!("pub fn wide({}) -> i32 {{\n", args.join(", "));
    for i in 0..150 {
        wide.push_str(&format!("let v{i} = a0.wrapping_add({i});\n"));
    }
    wide.push_str("v0\n}\n");
    programs.push(wide);

    // Adversarial mutations of async + unsafe + macro patterns
    let fragments = [
        "async fn a() { std::thread::sleep(std::time::Duration::from_millis(1)); }",
        "unsafe impl Send for Foo {}",
        "static mut G: usize = 0;",
        "fn b() { let _ = Command::new(\"sh\").arg(\"-c\").arg(format!(\"ls {}\", 1)); }",
        "fn c(s: &str) { assert!(s.len() == 0); }",
        "fn d() { let _ = Box::leak(Box::new(\"hello\".to_string())); }",
        "fn e() { let _ = std::mem::forget(vec![1, 2, 3]); }",
        "fn f() { let _ = [1,2].iter().nth(0); }",
    ];
    for (i, frag) in fragments.iter().enumerate() {
        programs.push(frag.to_string());
        // Combine pairs for cross-rule interactions
        let next = fragments[(i + 1) % fragments.len()];
        programs.push(format!("{frag}\n{next}\n"));
    }

    programs
}

#[test]
fn fuzz_ast_and_security_rules_are_crash_free_fast_and_deterministic() {
    let project = fuzz_project();
    let config = NurseConfig::default();
    let corpus = generate_fuzz_corpus();

    for (idx, src) in corpus.iter().enumerate() {
        let start = Instant::now();
        let lines: Vec<String> = src.lines().map(String::from).collect();

        let sec1 = scan_secrets_in_source("src/fuzz.rs", src);
        let sec2 = scan_secrets_in_source("src/fuzz.rs", src);
        assert_eq!(sec1, sec2, "secret scan non-deterministic on case {idx}");

        if let Ok(parsed) = syn::parse_file(src) {
            let ctx = AstScanContext::from_project("src/fuzz.rs", &lines, &project, &config, true);
            let d1 = run_ast_rules(&ctx, &parsed);
            let d2 = run_ast_rules(&ctx, &parsed);

            let ids1: Vec<String> = d1.iter().map(|d| d.identity()).collect();
            let ids2: Vec<String> = d2.iter().map(|d| d.identity()).collect();
            assert_eq!(ids1, ids2, "AST scan non-deterministic on case {idx}");
        }

        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < 200,
            "fuzz case {idx} took {}ms (budget < 200ms)",
            elapsed.as_millis()
        );
    }
}
