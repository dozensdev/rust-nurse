use crate::brand::{CONFIG_FILENAMES, PRIMARY_CONFIG_FILENAME};
use crate::error::{NurseError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSeveritySetting {
    Off,
    Warn,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct IgnoreOverride {
    pub files: Vec<String>,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct IgnoreConfig {
    pub rules: Vec<String>,
    pub files: Vec<String>,
    pub overrides: Vec<IgnoreOverride>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NurseConfig {
    pub warnings: Option<bool>,
    pub clippy: Option<bool>,
    pub respect_inline_disables: Option<bool>,
    pub max_function_lines: Option<usize>,
    pub max_function_args: Option<usize>,
    pub max_nesting_depth: Option<usize>,
    pub rules: BTreeMap<String, RuleSeveritySetting>,
    pub categories: BTreeMap<String, RuleSeveritySetting>,
    pub ignore: IgnoreConfig,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: NurseConfig,
    pub path: Option<PathBuf>,
}

/// Loads config walking up from `start_dir` to `boundary_dir` (e.g. workspace root).
/// Precedence: `rust-nurse.toml` / `nurse.toml` / `.rust-nurse.toml`, then `Cargo.toml` metadata.
pub fn load_config(start_dir: &Path, boundary_dir: &Path) -> Result<LoadedConfig> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        for filename in CONFIG_FILENAMES {
            let candidate = dir.join(filename);
            if candidate.is_file() {
                let raw =
                    fs::read_to_string(&candidate).map_err(|source| NurseError::ConfigRead {
                        path: candidate.clone(),
                        source,
                    })?;
                let config: NurseConfig =
                    toml::from_str(&raw).map_err(|err| NurseError::ConfigParse {
                        path: candidate.clone(),
                        message: err.to_string(),
                    })?;
                return Ok(LoadedConfig {
                    config,
                    path: Some(candidate),
                });
            }
        }

        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.is_file() {
            if let Some(config) = try_load_from_cargo_toml(&cargo_toml)? {
                return Ok(LoadedConfig {
                    config,
                    path: Some(cargo_toml),
                });
            }
        }

        if dir == boundary_dir {
            break;
        }
        current = dir.parent();
    }

    Ok(LoadedConfig {
        config: NurseConfig::default(),
        path: None,
    })
}

#[derive(Debug, Deserialize)]
struct CargoMetadataWrapper {
    #[serde(rename = "rust-nurse")]
    rust_nurse: Option<NurseConfig>,
}

#[derive(Debug, Deserialize)]
struct CargoTomlPartial {
    package: Option<CargoSectionWithMetadata>,
    workspace: Option<CargoSectionWithMetadata>,
}

#[derive(Debug, Deserialize)]
struct CargoSectionWithMetadata {
    metadata: Option<CargoMetadataWrapper>,
}

fn try_load_from_cargo_toml(path: &Path) -> Result<Option<NurseConfig>> {
    let raw = fs::read_to_string(path).map_err(|source| NurseError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let parsed: CargoTomlPartial = toml::from_str(&raw).map_err(|err| NurseError::ConfigParse {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;

    if let Some(cfg) = parsed
        .package
        .and_then(|p| p.metadata)
        .and_then(|m| m.rust_nurse)
    {
        return Ok(Some(cfg));
    }
    if let Some(cfg) = parsed
        .workspace
        .and_then(|w| w.metadata)
        .and_then(|m| m.rust_nurse)
    {
        return Ok(Some(cfg));
    }
    Ok(None)
}

/// Updates or creates `rust-nurse.toml` (or an existing config file) with the given rule override.
/// Passing `None` removes an existing override (restoring default behavior).
pub fn update_rule_severity_config(
    start_dir: &Path,
    boundary_dir: &Path,
    rule_id: &str,
    setting: Option<RuleSeveritySetting>,
) -> Result<PathBuf> {
    update_severity_config_impl(
        start_dir,
        boundary_dir,
        rule_id,
        setting,
        SeverityTarget::Rule,
    )
}

/// Updates or creates `rust-nurse.toml` (or an existing config file) with the given
/// category-wide severity override. Passing `None` removes an existing override.
pub fn update_category_config(
    start_dir: &Path,
    boundary_dir: &Path,
    category: &str,
    setting: Option<RuleSeveritySetting>,
) -> Result<PathBuf> {
    update_severity_config_impl(
        start_dir,
        boundary_dir,
        category,
        setting,
        SeverityTarget::Category,
    )
}

#[derive(Clone, Copy)]
enum SeverityTarget {
    Rule,
    Category,
}

fn update_severity_config_impl(
    start_dir: &Path,
    boundary_dir: &Path,
    key: &str,
    setting: Option<RuleSeveritySetting>,
    target: SeverityTarget,
) -> Result<PathBuf> {
    let loaded = load_config(start_dir, boundary_dir)?;
    let target_path = match loaded.path {
        Some(p) if p.file_name().and_then(|n| n.to_str()) != Some("Cargo.toml") => p,
        _ => boundary_dir.join(PRIMARY_CONFIG_FILENAME),
    };

    let mut cfg = loaded.config;
    match (target, setting) {
        (SeverityTarget::Rule, Some(s)) => {
            cfg.rules.insert(key.to_string(), s);
        }
        (SeverityTarget::Rule, None) => {
            cfg.rules.remove(key);
        }
        (SeverityTarget::Category, Some(s)) => {
            cfg.categories.insert(key.to_string(), s);
        }
        (SeverityTarget::Category, None) => {
            cfg.categories.remove(key);
        }
    }

    let serialized = toml::to_string_pretty(&cfg).map_err(|err| NurseError::ConfigParse {
        path: target_path.clone(),
        message: err.to_string(),
    })?;
    fs::write(&target_path, serialized)?;
    Ok(target_path)
}
