use crate::brand::CACHE_DIR_NAME;
use crate::types::Diagnostic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct FileCacheData {
    pub ruleset_hash: String,
    pub entries: HashMap<String, CachedFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileEntry {
    pub content_hash: String,
    pub diagnostics: Vec<Diagnostic>,
}

pub struct FileLintCache {
    cache_path: PathBuf,
    data: FileCacheData,
    dirty: bool,
}

impl FileLintCache {
    pub fn load(workspace_root: &Path, ruleset_hash: &str) -> Self {
        let cache_path = workspace_root
            .join(CACHE_DIR_NAME)
            .join("file-lint-cache.json");

        let data = fs::read_to_string(&cache_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<FileCacheData>(&raw).ok())
            .filter(|d| d.ruleset_hash == ruleset_hash)
            .unwrap_or_else(|| FileCacheData {
                ruleset_hash: ruleset_hash.to_string(),
                entries: HashMap::new(),
            });

        Self {
            cache_path,
            data,
            dirty: false,
        }
    }

    pub fn get(&self, rel_path: &str, content_hash: &str) -> Option<&[Diagnostic]> {
        self.data
            .entries
            .get(rel_path)
            .filter(|entry| entry.content_hash == content_hash)
            .map(|entry| entry.diagnostics.as_slice())
    }

    pub fn insert(&mut self, rel_path: String, content_hash: String, diagnostics: Vec<Diagnostic>) {
        self.data.entries.insert(
            rel_path,
            CachedFileEntry {
                content_hash,
                diagnostics,
            },
        );
        self.dirty = true;
    }

    pub fn save(&self) {
        if !self.dirty {
            return;
        }
        // Only persist when the workspace root is a real cargo project, so
        // ad-hoc scans of arbitrary directories never pollute the scanned tree.
        if !is_cargo_project_root(self.workspace_root()) {
            return;
        }
        if let Some(parent) = self.cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(&self.data) {
            let _ = fs::write(&self.cache_path, json);
        }
    }

    fn workspace_root(&self) -> &Path {
        self.cache_path
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."))
    }
}

/// True when `dir` itself contains a `Cargo.toml` (package or workspace root).
/// Used to keep `.rust-nurse-cache/` out of directories that merely got scanned.
fn is_cargo_project_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
}

/// Cached `ProjectInfo` so `cargo metadata` does not have to run on every scan.
#[derive(Debug, Serialize, Deserialize)]
pub struct ProjectInfoCache {
    pub key: String,
    pub info: serde_json::Value,
}

impl ProjectInfoCache {
    /// Returns the cached project info when `key` matches. The caller refreshes
    /// volatile fields (e.g. `source_file_count`) after a hit.
    pub fn load_matching(path: &Path, key: &str) -> Option<serde_json::Value> {
        let raw = fs::read_to_string(path).ok()?;
        let parsed: ProjectInfoCache = serde_json::from_str(&raw).ok()?;
        if parsed.key == key {
            Some(parsed.info)
        } else {
            None
        }
    }

    pub fn save(path: &Path, key: String, info: &serde_json::Value) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let payload = ProjectInfoCache {
            key,
            info: info.clone(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            let _ = fs::write(path, json);
        }
    }
}

/// mtime (nanos) + size fingerprint used for cache invalidation.
pub fn file_fingerprint(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((mtime.as_nanos(), meta.len()))
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WholeScanCache {
    pub key: String,
    pub raw_diagnostics: Vec<Diagnostic>,
}

impl WholeScanCache {
    pub fn load_matching(workspace_root: &Path, key: &str) -> Option<Vec<Diagnostic>> {
        let path = workspace_root
            .join(CACHE_DIR_NAME)
            .join("whole-scan-cache.json");
        let raw = fs::read_to_string(path).ok()?;
        let parsed: WholeScanCache = serde_json::from_str(&raw).ok()?;
        if parsed.key == key {
            Some(parsed.raw_diagnostics)
        } else {
            None
        }
    }

    pub fn save(workspace_root: &Path, key: String, raw_diagnostics: &[Diagnostic]) {
        let path = workspace_root
            .join(CACHE_DIR_NAME)
            .join("whole-scan-cache.json");
        // Same pollution guard as the per-file cache: never write into a
        // directory that is not a real cargo project root.
        if !is_cargo_project_root(workspace_root) {
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let payload = WholeScanCache {
            key,
            raw_diagnostics: raw_diagnostics.to_vec(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            let _ = fs::write(path, json);
        }
    }
}
