use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NurseError {
    #[error("No Cargo project found at or above {0}")]
    NoCargoProject(PathBuf),

    #[error("Failed to read configuration file {path}: {source}")]
    ConfigRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to parse configuration file {path}: {message}")]
    ConfigParse { path: PathBuf, message: String },

    #[error("Failed to run cargo metadata in {path}: {message}")]
    CargoMetadata { path: PathBuf, message: String },

    #[error("Git command failed: {0}")]
    Git(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, NurseError>;
