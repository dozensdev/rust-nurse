/// Central branding & naming constants so renaming the tool requires editing only this file
/// (plus Cargo.toml package names).
pub const APP_NAME: &str = "rust-nurse";
pub const APP_URL: &str = "https://github.com/rust-nurse/rust-nurse";
pub const CACHE_DIR_NAME: &str = ".rust-nurse-cache";
pub const PRIMARY_CONFIG_FILENAME: &str = "rust-nurse.toml";
pub const CONFIG_FILENAMES: &[&str] = &["rust-nurse.toml", "nurse.toml", ".rust-nurse.toml"];
pub const INLINE_DISABLE_LINE: &str = "rust-nurse-disable-line";
pub const INLINE_DISABLE_NEXT_LINE: &str = "rust-nurse-disable-next-line";
pub const DEFAULT_WORKFLOW_FILENAME: &str = "rust-nurse.yml";
pub const DEFAULT_SARIF_FILENAME: &str = "rust-nurse.sarif";
