use rust_nurse_analyzers::duplicates::find_duplicate_functions;
use rust_nurse_core::ProjectInfo;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn temp_project(root: &std::path::Path) -> ProjectInfo {
    ProjectInfo {
        root_dir: root.to_path_buf(),
        workspace_root: root.to_path_buf(),
        name: "dup-test".to_string(),
        is_workspace: false,
        rust_edition: "2024".to_string(),
        crates: vec![],
        capabilities: BTreeSet::new(),
        source_file_count: 1,
        has_cargo_lock: false,
    }
}

#[test]
fn duplicate_function_detects_identical_and_renamed_local_bodies() {
    let temp = tempfile::tempdir().unwrap();
    let file_path = temp.path().join("src").join("lib.rs");
    fs::create_dir_all(file_path.parent().unwrap()).unwrap();

    let code = r#"
pub fn one(input: i32) -> i32 {
    let alpha = input + 1;
    let beta = alpha * 2;
    let gamma = beta + 3;
    let delta = gamma - 4;
    let epsilon = delta + 5;
    let zeta = epsilon * 2;
    let eta = zeta + 7;
    let theta = eta - 1;
    let iota = theta + 9;
    let kappa = iota * 3;
    kappa + 10
}

pub fn two(input: i32) -> i32 {
    let alpha = input + 1;
    let beta = alpha * 2;
    let gamma = beta + 3;
    let delta = gamma - 4;
    let epsilon = delta + 5;
    let zeta = epsilon * 2;
    let eta = zeta + 7;
    let theta = eta - 1;
    let iota = theta + 9;
    let kappa = iota * 3;
    kappa + 10
}

pub fn three_renamed(input: i32) -> i32 {
    let a1 = input + 1;
    let b1 = a1 * 2;
    let c1 = b1 + 3;
    let d1 = c1 - 4;
    let e1 = d1 + 5;
    let f1 = e1 * 2;
    let g1 = f1 + 7;
    let h1 = g1 - 1;
    let i1 = h1 + 9;
    let j1 = i1 * 3;
    j1 + 10
}

pub fn different(input: i32) -> i32 {
    let x = input * 10;
    let y = x + 42;
    let z = y - 7;
    let w = z * 3;
    let u = w + 1;
    let v = u - 2;
    let p = v + 3;
    let q = p * 4;
    let r = q - 5;
    let s = r + 6;
    s * 99
}
"#;
    fs::write(&file_path, code).unwrap();

    let project = temp_project(temp.path());
    let diags = find_duplicate_functions(&project, &[PathBuf::from(&file_path)]);
    let msgs: Vec<&str> = diags.iter().map(|d| d.message.as_str()).collect();

    assert_eq!(
        diags.len(),
        2,
        "expected 2 duplicates (two, three_renamed), got {msgs:?}"
    );
    assert!(msgs.iter().any(|m| m.contains("`two`")));
    assert!(msgs.iter().any(|m| m.contains("`three_renamed`")));
    assert!(!msgs.iter().any(|m| m.contains("`different`")));
}
