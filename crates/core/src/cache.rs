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
        if let Some(parent) = self.cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(&self.data) {
            let _ = fs::write(&self.cache_path, json);
        }
    }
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
