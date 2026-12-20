use crate::cache::{ProjectInfoCache, file_fingerprint, hash_bytes};
use crate::error::{NurseError, Result};
use crate::types::{CrateInfo, FileContext, ProjectInfo};
use cargo_metadata::{DependencyKind, MetadataCommand, TargetKind};
use ignore::WalkBuilder;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const PROJECT_INFO_CACHE_FILENAME: &str = "project-info-cache.json";

/// Cache key covering everything `cargo metadata` depends on: the tool version,
/// the scan target, the nearest manifest, and (when present) the lockfile whose
/// mtime changes whenever any workspace member's dependency graph changes.
fn project_info_cache_key(abs_target: &Path, manifest_path: &Path) -> String {
    let manifest_fp = file_fingerprint(manifest_path);
    let lock_fp = manifest_path
        .parent()
        .and_then(|p| {
            let lock = p.join("Cargo.lock");
            lock.is_file().then_some(lock)
        })
        .and_then(|lock| file_fingerprint(&lock));
    hash_bytes(
        format!(
            "{}|{}|{}|{:?}|{:?}",
            env!("CARGO_PKG_VERSION"),
            abs_target.display(),
            manifest_path.display(),
            manifest_fp,
            lock_fp
        )
        .as_bytes(),
    )
}

/// Loads a cached `ProjectInfo` when the manifest/lockfile fingerprint still
/// matches, refreshing volatile fields (`source_file_count`) from a fresh walk.
fn load_cached_project_info(abs_target: &Path, manifest_path: &Path) -> Option<ProjectInfo> {
    let cache_path = manifest_path
        .parent()?
        .join(crate::brand::CACHE_DIR_NAME)
        .join(PROJECT_INFO_CACHE_FILENAME);
    let key = project_info_cache_key(abs_target, manifest_path);
    let info_value = ProjectInfoCache::load_matching(&cache_path, &key)?;
    let mut info: ProjectInfo = serde_json::from_value(info_value).ok()?;
    info.source_file_count = list_rust_source_files(abs_target).len();
    Some(info)
}

fn save_cached_project_info(abs_target: &Path, manifest_path: &Path, info: &ProjectInfo) {
    let Some(cache_dir) = manifest_path
        .parent()
        .map(|p| p.join(crate::brand::CACHE_DIR_NAME))
    else {
        return;
    };
    let cache_path = cache_dir.join(PROJECT_INFO_CACHE_FILENAME);
    if let Ok(value) = serde_json::to_value(info) {
        let key = project_info_cache_key(abs_target, manifest_path);
        ProjectInfoCache::save(&cache_path, key, &value);
    }
}

const TRACKED_ECOSYSTEM_DEPS: &[(&str, &str)] = &[
    ("tokio", "tokio"),
    ("async-std", "async-std"),
    ("smol", "smol"),
    ("futures", "futures"),
    ("axum", "axum"),
    ("actix-web", "actix-web"),
    ("rocket", "rocket"),
    ("warp", "warp"),
    ("tonic", "tonic"),
    ("hyper", "hyper"),
    ("reqwest", "reqwest"),
    ("sqlx", "sqlx"),
    ("diesel", "diesel"),
    ("sea-orm", "sea-orm"),
    ("serde", "serde"),
    ("bevy", "bevy"),
    ("wasm-bindgen", "wasm-bindgen"),
    ("tracing", "tracing"),
    ("log", "log"),
    ("regex", "regex"),
    ("anyhow", "anyhow"),
    ("thiserror", "thiserror"),
];

pub fn normalize_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

pub fn discover_project(target_dir: &Path) -> Result<ProjectInfo> {
    let abs_target =
        normalize_path(fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf()));
    let source_files = list_rust_source_files(&abs_target);
    let manifest_opt = find_nearest_cargo_toml(&abs_target);

    // Fast path: reuse the last `cargo metadata` result while the manifest and
    // lockfile fingerprints are unchanged (saves ~90ms per scan).
    if let Some(ref manifest_path) = manifest_opt {
        if let Some(cached) = load_cached_project_info(&abs_target, manifest_path) {
            return Ok(cached);
        }
    }

    let metadata = match manifest_opt {
        Some(ref manifest_path) => MetadataCommand::new()
            .manifest_path(manifest_path)
            .no_deps()
            .exec()
            .ok(),
        None => None,
    };

    let Some(metadata) = metadata else {
        if source_files.is_empty() {
            return Err(NurseError::NoCargoProject(abs_target));
        }
        return Ok(build_fallback_project_info(&abs_target, &source_files));
    };

    let workspace_root = metadata.workspace_root.clone().into_std_path_buf();
    let workspace_members: BTreeSet<_> = metadata.workspace_members.iter().cloned().collect();

    let mut crates = Vec::new();
    let mut capabilities = BTreeSet::new();

    for pkg in &metadata.packages {
        if !workspace_members.contains(&pkg.id) {
            continue;
        }
        let pkg_dir = pkg
            .manifest_path
            .parent()
            .map(|p| p.as_std_path().to_path_buf())
            .unwrap_or_else(|| workspace_root.clone());

        let is_lib = pkg.targets.iter().any(|t| {
            t.kind.iter().any(|k| {
                matches!(
                    k,
                    TargetKind::Lib
                        | TargetKind::RLib
                        | TargetKind::DyLib
                        | TargetKind::CDyLib
                        | TargetKind::StaticLib
                        | TargetKind::ProcMacro
                )
            })
        });
        let is_bin = pkg
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| matches!(k, TargetKind::Bin)));

        if is_lib {
            capabilities.insert("lib".to_string());
        }
        if is_bin {
            capabilities.insert("bin".to_string());
        }

        let mut deps = Vec::new();
        let mut dev_deps = Vec::new();
        for dep in &pkg.dependencies {
            let effective_name = dep.rename.clone().unwrap_or_else(|| dep.name.clone());
            match dep.kind {
                DependencyKind::Development => dev_deps.push(effective_name),
                _ => deps.push(effective_name),
            }
            for &(crate_name, cap) in TRACKED_ECOSYSTEM_DEPS {
                if dep.name == crate_name {
                    capabilities.insert(cap.to_string());
                }
            }
        }

        crates.push(CrateInfo {
            name: pkg.name.clone(),
            version: pkg.version.to_string(),
            edition: pkg.edition.to_string(),
            manifest_path: pkg.manifest_path.clone().into_std_path_buf(),
            root_dir: pkg_dir,
            is_lib,
            is_bin,
            dependencies: deps,
            dev_dependencies: dev_deps,
        });
    }

    if capabilities.contains("tokio")
        || capabilities.contains("async-std")
        || capabilities.contains("smol")
    {
        capabilities.insert("async".to_string());
    }

    if capabilities.contains("axum")
        || capabilities.contains("actix-web")
        || capabilities.contains("rocket")
        || capabilities.contains("warp")
        || capabilities.contains("tonic")
    {
        capabilities.insert("web".to_string());
    }

    let is_workspace = crates.len() > 1;
    if is_workspace {
        capabilities.insert("workspace".to_string());
    }

    let project_name = if crates.len() == 1 {
        crates[0].name.clone()
    } else {
        workspace_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("workspace")
            .to_string()
    };

    let rust_edition = crates
        .first()
        .map(|c| c.edition.clone())
        .unwrap_or_else(|| "2021".to_string());

    let has_cargo_lock = workspace_root.join("Cargo.lock").is_file();

    let project = ProjectInfo {
        root_dir: abs_target,
        workspace_root,
        name: project_name,
        is_workspace,
        rust_edition,
        crates,
        capabilities,
        source_file_count: source_files.len(),
        has_cargo_lock,
    };
    if let Some(ref manifest_path) = manifest_opt {
        save_cached_project_info(&project.root_dir, manifest_path, &project);
    }
    Ok(project)
}

fn build_fallback_project_info(abs_target: &Path, source_files: &[PathBuf]) -> ProjectInfo {
    let name = abs_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rust-project")
        .to_string();

    let mut capabilities = BTreeSet::new();
    capabilities.insert("lib".to_string());
    capabilities.insert("bin".to_string());
    // Enable async/web checks on loose files or fallback projects so rules are not silently hidden.
    capabilities.insert("async".to_string());
    capabilities.insert("tokio".to_string());
    capabilities.insert("web".to_string());
    capabilities.insert("reqwest".to_string());

    // Best-effort scan of Cargo.toml text for ecosystem capabilities
    let cargo_toml = abs_target.join("Cargo.toml");
    if let Ok(raw) = fs::read_to_string(&cargo_toml) {
        for &(crate_name, cap) in TRACKED_ECOSYSTEM_DEPS {
            if raw.contains(crate_name) {
                capabilities.insert(cap.to_string());
            }
        }
        if capabilities.contains("tokio")
            || capabilities.contains("async-std")
            || capabilities.contains("smol")
        {
            capabilities.insert("async".to_string());
        }
        if capabilities.contains("axum")
            || capabilities.contains("actix-web")
            || capabilities.contains("rocket")
            || capabilities.contains("warp")
            || capabilities.contains("tonic")
        {
            capabilities.insert("web".to_string());
        }
    }

    ProjectInfo {
        root_dir: abs_target.to_path_buf(),
        workspace_root: abs_target.to_path_buf(),
        name,
        is_workspace: false,
        rust_edition: "2021".to_string(),
        crates: Vec::new(),
        capabilities,
        source_file_count: source_files.len(),
        has_cargo_lock: abs_target.join("Cargo.lock").is_file(),
    }
}

pub fn find_nearest_cargo_toml(start_dir: &Path) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

pub fn list_rust_source_files(root_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let walker = WalkBuilder::new(root_dir)
        .hidden(true)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != "target" && name != ".git" && name != "node_modules"
        })
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            files.push(path.to_path_buf());
        }
    }
    files.sort();
    files
}

pub fn classify_file_context(relative_path: &str) -> Option<FileContext> {
    let normalized = relative_path.replace('\\', "/");
    let segments: Vec<&str> = normalized.split('/').collect();

    let under_src = segments.contains(&"src");
    if (!under_src && segments.contains(&"tests")) || normalized.ends_with("_test.rs") {
        return Some(FileContext::Test);
    }
    if (!under_src && segments.contains(&"benches")) || normalized.ends_with("_bench.rs") {
        return Some(FileContext::Bench);
    }
    if !under_src && segments.contains(&"examples") {
        return Some(FileContext::Example);
    }
    if normalized == "build.rs" || normalized.ends_with("/build.rs") {
        return Some(FileContext::BuildScript);
    }
    None
}
