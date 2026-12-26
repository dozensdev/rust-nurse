use rust_nurse_core::{NurseConfig, ProjectInfo};
use rust_nurse_rules::ast_visitor::{AstScanContext, run_ast_rules};
use rust_nurse_rules::security_scan::{scan_config_and_key_files, scan_secrets_in_source};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn sample_project(caps: &[&str]) -> ProjectInfo {
    ProjectInfo {
        root_dir: PathBuf::from("."),
        workspace_root: PathBuf::from("."),
        name: "sample".to_string(),
        is_workspace: false,
        rust_edition: "2024".to_string(),
        crates: vec![],
        capabilities: caps.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
        source_file_count: 1,
        has_cargo_lock: true,
    }
}

#[test]
fn detects_unwrap_async_blocking_and_unsafe_without_safety() {
    let code = r#"
async fn handler(x: Option<i32>) -> i32 {
    std::thread::sleep(std::time::Duration::from_millis(10));
    unsafe {
        let p = &x as *const Option<i32>;
        let _ = *p;
    }
    x.unwrap()
}

#[cfg(test)]
mod tests {
    #[test]
    fn ok_in_test() {
        let y: Option<i32> = Some(1);
        assert_eq!(y.unwrap(), 1);
    }
}
"#;

    let project = sample_project(&["tokio", "async", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);

    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();
    assert!(rules.contains(&"no-blocking-in-async"), "got {rules:?}");
    assert!(
        rules.contains(&"no-unsafe-without-safety-comment"),
        "got {rules:?}"
    );
    assert!(rules.contains(&"no-unwrap-in-prod"), "got {rules:?}");
    // Ensure test module unwrap was not flagged
    assert_eq!(
        rules.iter().filter(|&&r| r == "no-unwrap-in-prod").count(),
        1
    );
}

#[test]
fn allows_unsafe_with_safety_comment() {
    let code = r#"
pub fn read_ptr(p: *const i32) -> i32 {
    // SAFETY: caller guarantees `p` is valid and aligned.
    unsafe { *p }
}
"#;
    let project = sample_project(&["lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);
    assert!(
        !diags
            .iter()
            .any(|d| d.rule == "no-unsafe-without-safety-comment")
    );
}

#[test]
fn detects_hardcoded_aws_secret() {
    let code = r#"const KEY: &str = "AKIAABCDEFGHIJKLMNOP";"#;
    let diags = scan_secrets_in_source("src/config.rs", code);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule, "no-hardcoded-secrets");

    // AWS's official documentation example key is a known-benign sentinel
    let sentinel = r#"const KEY: &str = "AKIAIOSFODNN7EXAMPLE";"#;
    assert!(scan_secrets_in_source("src/config.rs", sentinel).is_empty());

    // Production file whose name happens to contain "test" must still be scanned
    let diags_attest = scan_secrets_in_source("src/attestation.rs", code);
    assert_eq!(diags_attest.len(), 1);

    // Test files are skipped
    let diags_test = scan_secrets_in_source("tests/auth_test.rs", code);
    assert!(diags_test.is_empty());
}

#[test]
fn detects_std_mutex_in_async() {
    let code = r#"
async fn foo() {
    let _m = std::sync::Mutex::new(1);
}
"#;
    let project = sample_project(&["tokio", "async", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);
    assert!(diags.iter().any(|d| d.rule == "no-std-mutex-in-async"));
}

#[test]
fn detects_guideline_and_nomicon_rules() {
    let code = r#"
#![allow(warnings)]
pub use inner::*;
static mut GLOBAL: i32 = 0;

pub struct UndocumentedConfig {
    pub x: i32,
}

pub struct ManualDebug {
    pub y: i32,
}

impl std::fmt::Debug for ManualDebug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}

async fn run_all(opt: Option<i32>, mut buf: String) -> i32 {
    std::env::set_var("FOO", "bar");
    let _rc = std::rc::Rc::new(1);
    buf.push_str(&format!("val={}", 1));
    if opt.is_none() {
        std::process::exit(1);
    }
    opt.map(|v| v + 1).unwrap_or(0)
}
"#;
    let project = sample_project(&["tokio", "async", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);
    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();

    for expected in [
        "no-global-allow-warnings",
        "avoid-wildcard-reexport",
        "no-static-mut",
        "missing-debug-on-pub-type",
        "no-env-set-var",
        "no-rc-in-async",
        "no-string-push-str-format",
        "no-std-exit-in-lib",
        "no-map-unwrap-or",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }

    // ManualDebug has `impl Debug`, so `missing-debug-on-pub-type` must fire only once (for UndocumentedConfig)
    assert_eq!(
        rules
            .iter()
            .filter(|&&r| r == "missing-debug-on-pub-type")
            .count(),
        1
    );
}

#[test]
fn detects_high_assurance_and_perf_rules() {
    let code = r#"
struct Marker;
unsafe impl Send for Marker {}

pub fn audit_me(m: std::sync::Mutex<i32>, s: &str, slice: &[u8], iter: std::slice::Iter<'_, u8>) {
    let _ = m.lock().unwrap();
    let _z: i32 = unsafe { std::mem::zeroed() };
    let _p = std::env::temp_dir().join("fixed.tmp");
    let _v: Vec<u8> = Vec::with_capacity(0);
    let _first = iter.nth(0);
    let _empty = s.chars().count() == 0;
    let _txt = format!("x={}", s.to_string());
    let _byte = unsafe { *slice.get_unchecked(0) };
    let _r = std::panic::catch_unwind(|| 1);
    assert!(s.len() == 3);
}
"#;
    let project = sample_project(&["lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);
    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();

    for expected in [
        "no-unsafe-impl-without-safety",
        "no-drop-lock-guard",
        "no-mem-zeroed",
        "no-temp-dir-fixed-path",
        "no-vec-with-capacity-zero",
        "no-iter-nth-zero",
        "no-chars-count-is-empty",
        "no-to-string-in-format",
        "no-get-unchecked",
        "no-catch-unwind-in-lib",
        "no-assert-in-lib",
        "no-bool-assert-comparison",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }
}

#[test]
fn catches_probe_aliases_macros_taint_and_trivial_safety() {
    let code = r#"
use std::mem as m;
use std::sync::Mutex;

const DB_PASSWORD: &str = "hunter2-super-secret";

async fn probe(v: Option<i32>, id: &str, host: &str, path_part: &str, x: i32) {
    let _: i64 = unsafe { m::transmute(1u64) };
    let _mu = Mutex::new(1);
    let q = format!("SELECT * FROM users WHERE id = {}", id);
    let _ = sqlx::query(&q);
    let _ = std::fs::read(format!("/var/data/{}", path_part));
    let _ = reqwest::get(format!("http://{}", host));
    let _bad = x / 0;
    println!("{}", v.unwrap());
    let _ = async { 42 };
    let uninit = std::mem::MaybeUninit::<i32>::uninit();
    let _ = unsafe { uninit.assume_init() };
    // SAFETY: trust me
    unsafe {
        let p = &x as *const i32;
        let _ = *p;
    }
}
"#;
    let project = sample_project(&["tokio", "async", "reqwest", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/tests/prod.rs", &lines, &project, &config, true);
    let mut diags = scan_secrets_in_source("src/tests/prod.rs", code);
    diags.extend(run_ast_rules(&ctx, &parsed));
    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();

    for expected in [
        "no-hardcoded-secrets",
        "no-mem-transmute",
        "no-std-mutex-in-async",
        "no-sql-format-injection",
        "no-path-traversal",
        "no-ssrf-format-url",
        "no-div-by-zero",
        "no-unwrap-in-prod",
        "no-dropped-future",
        "no-assume-init",
        "no-unsafe-without-safety-comment",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }
}

#[test]
fn allows_joined_filename_and_catches_spawn_alias_and_pub_params() {
    let code = r#"
use tokio::spawn;

pub fn safe_write(dir: &std::path::Path, safe_name: &str, txt: &str) {
    let _ = std::fs::write(dir.join(format!("{safe_name}.txt")), txt);
}

pub fn sanitized_replace_write(dir: &std::path::Path, raw: &str, txt: &str) {
    let clean = raw.replace(['/', '\\', ':'], "_");
    let _ = std::fs::write(dir.join(format!("{clean}.txt")), txt);
}

pub fn unsafe_join_write(dir: &std::path::Path, user: &str, txt: &str) {
    let _ = std::fs::write(dir.join(format!("{user}.txt")), txt);
}

pub fn unsafe_read(user: &str) {
    let _ = std::fs::read_to_string(user);
}

pub async fn unsafe_ssrf(url: &str) {
    let _ = reqwest::get(url);
}

fn spawn_aliased() {
    spawn(async {
        let _ = 1;
    });
}
"#;
    let project = sample_project(&["tokio", "async", "reqwest", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);

    let path_traversal_lines: Vec<usize> = diags
        .iter()
        .filter(|d| d.rule == "no-path-traversal")
        .map(|d| d.line)
        .collect();
    assert_eq!(
        path_traversal_lines.len(),
        2,
        "expected unsafe_join_write and unsafe_read, got {path_traversal_lines:?}"
    );
    assert!(diags.iter().any(|d| d.rule == "no-ssrf-format-url"));
    assert!(diags.iter().any(|d| d.rule == "no-spawn-without-handle"));
}

#[test]
fn scans_config_and_pem_files_for_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    fs::write(
        root.join("config.toml"),
        "db_password = \"super-secret-value\"\n",
    )
    .unwrap();
    fs::write(root.join("app.yaml"), "api_key: \"AKIAABCDEFGHIJKLMNOP\"\n").unwrap();
    fs::write(
        root.join("creds.json"),
        "{\"jwt_secret\": \"my-real-jwt-secret-123\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("key.pem"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n",
    )
    .unwrap();
    // Lockfiles and example/template configs/placeholders must be skipped
    fs::write(root.join("Cargo.lock"), "api_key = \"should-be-ignored\"\n").unwrap();
    fs::write(
        root.join("config.example.toml"),
        "db_password = \"super-secret-value\"\n",
    )
    .unwrap();
    fs::write(
        root.join("env.json"),
        "{\"db_password\": \"${DB_PASSWORD}\", \"api_key\": \"test_not_real_123\"}\n",
    )
    .unwrap();

    let diags = scan_config_and_key_files(root);
    let files: Vec<&str> = diags.iter().map(|d| d.file_path.as_str()).collect();
    assert!(files.contains(&"config.toml"), "got {files:?}");
    assert!(files.contains(&"app.yaml"), "got {files:?}");
    assert!(files.contains(&"creds.json"), "got {files:?}");
    assert!(files.contains(&"key.pem"), "got {files:?}");
    assert!(!files.contains(&"Cargo.lock"), "got {files:?}");
    assert!(!files.contains(&"config.example.toml"), "got {files:?}");
    assert!(!files.contains(&"env.json"), "got {files:?}");
}

#[test]
fn detects_new_industrial_rules() {
    let code = r#"
async fn web_handler(res: Result<String, ()>, x: f64) {
    let _cors = CorsLayer::permissive();
    let _h = Md5::new();
    let _r = reqwest::blocking::get("https://example.com");
    let _leaked = Box::leak(Box::new(1));
    std::mem::forget(String::new());
    let _ = Command::new("sh").arg("-c").arg(format!("echo {}", x));
    if x == 0.1 {}
    let _s = res.unwrap_or(String::from("fallback-value"));
    match res {
        Ok(_) => {}
        Err(_) => {}
    }
}
"#;
    let project = sample_project(&["tokio", "async", "web", "reqwest", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);
    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();

    for expected in [
        "no-permissive-cors",
        "no-weak-crypto",
        "no-blocking-reqwest-in-async",
        "no-box-leak",
        "no-mem-forget",
        "no-command-shell-injection",
        "no-float-eq",
        "no-unwrap-or-else-default",
        "no-silent-error-drop",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }
}

#[test]
fn covers_imported_paths_async_without_deps_main_unwrap_float_cast_and_taint() {
    let code = r#"
use md5::Md5;
use tower_http::cors::CorsLayer;
use axum::extract::DefaultBodyLimit;
use std::process::Command;
use std::net::TcpStream;

fn build_query(user: &str) -> String {
    format!("SELECT * FROM users WHERE name = '{}'", user)
}

async fn un_gated_async(user: &str) {
    let _ = Command::new("ls").output();
    let _ = TcpStream::connect("127.0.0.1:8080");
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);

    let _h = Md5::new();
    let _c = CorsLayer::permissive();
    let _b = DefaultBodyLimit::disable();

    let q = build_query(user);
    let _ = sqlx::query(&q);

    let mut cmd_arg = String::from("echo ");
    cmd_arg.push_str(user);
    let _ = Command::new("sh").arg("-c").arg(cmd_arg);
    let _ = Command::new(format!("sh -c {}", user));
}

fn eq_floats(a: f64, b: f64) -> bool {
    a == b
}

fn lossy_expr_cast(x: u64) -> u8 {
    (x + 1) as u8
}

fn main() {
    let _ = Some(1).unwrap();
}
"#;
    // Empty capabilities: no tokio/web/reqwest in Cargo.toml
    let project = sample_project(&[]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/main.rs", &lines, &project, &config, false);
    let diags = run_ast_rules(&ctx, &parsed);
    let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();

    for expected in [
        "no-weak-crypto",
        "no-permissive-cors",
        "no-unbounded-body-limit",
        "no-sql-format-injection",
        "no-command-shell-injection",
        "no-float-eq",
        "no-lossy-as-cast",
        "no-unwrap-in-prod",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }

    let blocking_count = rules
        .iter()
        .filter(|r| **r == "no-blocking-in-async")
        .count();
    assert!(
        blocking_count >= 3,
        "expected >= 3 no-blocking-in-async findings, got {blocking_count} in {rules:?}"
    );
}

#[test]
fn detects_jwt_basic_auth_db_uri_and_nested_env_secrets() {
    let code = r#"
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
const AUTH: &str = "Basic dXNlcjpwYXNzd29yZA==";
const DB: &str = "postgres://admin:s3cr3tPass@db.internal/app";
"#;
    let src_diags = rust_nurse_rules::security_scan::scan_secrets_in_source("src/lib.rs", code);
    assert_eq!(
        src_diags.len(),
        3,
        "expected 3 secret findings, got {src_diags:?}"
    );

    let temp = tempfile::tempdir().unwrap();
    let nested = temp.path().join("services/api");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join(".env"), "DB_PASSWORD=supersecretvalue123\n").unwrap();

    let env_diags = rust_nurse_rules::security_scan::scan_env_files(temp.path());
    assert_eq!(
        env_diags.len(),
        1,
        "expected nested .env finding, got {env_diags:?}"
    );
    assert_eq!(env_diags[0].file_path, "services/api/.env");
}

#[test]
fn applies_multiple_fixes_on_single_line() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("src/lib.rs");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let code = "fn f(v: Vec<i32>) { let a = dbg!(1); let b = dbg!(2); let c = v.iter().collect::<Vec<_>>().len(); }";
    fs::write(&file, code).unwrap();

    let project = sample_project(&["lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);

    let summary = rust_nurse_rules::fixer::apply_safe_fixes(temp.path(), &diags);
    assert_eq!(summary.files_modified, 1);
    assert_eq!(summary.fixes_applied, 3);
    let updated = fs::read_to_string(&file).unwrap();
    assert!(!updated.contains("dbg!("), "updated: {updated}");
    assert!(updated.contains(".count()"), "updated: {updated}");
}

#[test]
fn avoids_false_positives_for_tokio_net_command_map_get_and_guarded_paths() {
    let code = r#"
use std::collections::HashMap;
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;

async fn map_get_not_ssrf(agent_id: &str, thread_id: &str) {
    let key = format!("{agent_id}:{thread_id}");
    let map: HashMap<String, i32> = HashMap::new();
    let _ = map.get(&key);
}

async fn tokio_async_primitives_not_blocking(addr: &str, root: &str, cmd: &str) -> std::io::Result<()> {
    let _listener = TcpListener::bind(addr).await?;
    let _ = tokio::net::TcpListener::bind(addr).await?;
    let _out = TokioCommand::new("powershell")
        .args(["-NoProfile", "-Command", cmd])
        .current_dir(root)
        .output()
        .await?;
    let _out2 = tokio::process::Command::new("powershell")
        .output()
        .await?;
    Ok(())
}

fn alnum_filtered_path(base_dir: &std::path::Path, thread_id: &str) {
    let tid: String = thread_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let spec_path = base_dir.join(format!("{tid}-scene.json"));
    let _ = std::fs::read(&spec_path);
    let _ = std::fs::write(&spec_path, b"ok");
}

async fn guarded_async_path(base_dir: &std::path::Path, raw: &str) -> Result<(), ()> {
    let guarded = base_dir.join(format!("{raw}.json"));
    if !guarded.starts_with(base_dir) {
        return Err(());
    }
    let _ = tokio::fs::write(&guarded, b"ok").await;
    Ok(())
}

async fn std_blocking_still_fires(addr: &str) {
    let _ = std::net::TcpListener::bind(addr);
    let _ = std::process::Command::new("ls").output();
}
"#;
    let project = sample_project(&["tokio", "async", "reqwest", "lib"]);
    let config = NurseConfig::default();
    let lines: Vec<String> = code.lines().map(String::from).collect();
    let parsed = syn::parse_file(code).unwrap();
    let ctx = AstScanContext::from_project("src/lib.rs", &lines, &project, &config, true);
    let diags = run_ast_rules(&ctx, &parsed);

    assert!(
        !diags.iter().any(|d| d.rule == "no-ssrf-format-url"),
        "unexpected SSRF findings: {diags:?}"
    );
    assert!(
        !diags.iter().any(|d| d.rule == "no-path-traversal"),
        "unexpected path traversal findings: {diags:?}"
    );

    let blocking: Vec<usize> = diags
        .iter()
        .filter(|d| d.rule == "no-blocking-in-async")
        .map(|d| d.line)
        .collect();
    assert_eq!(
        blocking.len(),
        2,
        "expected only std::net::TcpListener::bind and std::process::Command::output, got {blocking:?} ({diags:?})"
    );
}
