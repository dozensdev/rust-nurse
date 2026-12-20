use crate::error::{NurseError, Result};
use crate::project::normalize_path;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct GitInfo {
    pub repo_root: PathBuf,
    pub current_branch: Option<String>,
    pub head_sha: Option<String>,
}

pub fn get_git_info(dir: &Path) -> Option<GitInfo> {
    let root_out = run_git(dir, &["rev-parse", "--show-toplevel"]).ok()?;
    let repo_root = PathBuf::from(root_out.trim());
    let current_branch = run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "HEAD");
    let head_sha = run_git(dir, &["rev-parse", "HEAD"])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Some(GitInfo {
        repo_root,
        current_branch,
        head_sha,
    })
}

/// Returns a deterministic fingerprint of `HEAD` + working tree status + dirty diff
/// for whole-scan caching. Returns `None` outside a git repository.
pub fn get_worktree_fingerprint(dir: &Path) -> Option<String> {
    let head = run_git(dir, &["rev-parse", "HEAD"]).ok()?;
    let status = run_git(dir, &["status", "--porcelain"]).ok()?;
    let diff = run_git(dir, &["diff", "--no-color"]).unwrap_or_default();
    Some(crate::cache::hash_bytes(
        format!("{head}\n{status}\n{diff}").as_bytes(),
    ))
}

/// Returns `true` when the given git ref resolves to a commit.
fn git_ref_exists(dir: &Path, git_ref: &str) -> bool {
    run_git(
        dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{git_ref}^{{commit}}"),
        ],
    )
    .is_ok()
}

/// Resolves the effective base branch for diff scans.
///
/// When the requested ref does not exist and the caller used the documented
/// default (`main`), falls back to the other common default (`master`) and
/// then to `origin/main` so CI does not fail purely because of the branch name.
/// Any other (explicitly requested) ref is returned unchanged so typos fail loudly.
pub fn resolve_effective_base(dir: &Path, requested: &str) -> String {
    if requested != "main" || git_ref_exists(dir, requested) {
        return requested.to_string();
    }
    for candidate in ["master", "origin/main"] {
        if git_ref_exists(dir, candidate) {
            return candidate.to_string();
        }
    }
    requested.to_string()
}

pub fn get_changed_rust_files(
    dir: &Path,
    base_branch: &str,
    include_untracked: bool,
) -> Result<HashSet<PathBuf>> {
    validate_git_ref(base_branch)?;
    let git_info = get_git_info(dir)
        .ok_or_else(|| NurseError::Git("Not inside a git repository".to_string()))?;

    // Include committed diff against merge-base plus uncommitted working tree changes
    let merge_base = run_git(dir, &["merge-base", base_branch, "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| base_branch.to_string());
    validate_git_ref(&merge_base)?;

    let committed = run_git(
        dir,
        &[
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            &merge_base,
            "--",
        ],
    )?;
    let untracked = if include_untracked {
        run_git(dir, &["ls-files", "--others", "--exclude-standard"])?
    } else {
        String::new()
    };

    let mut files = HashSet::new();
    for line in committed.lines().chain(untracked.lines()) {
        let trimmed = line.trim();
        if trimmed.ends_with(".rs") {
            let full = git_info.repo_root.join(trimmed);
            if full.is_file() {
                files.insert(normalize_path(std::fs::canonicalize(&full).unwrap_or(full)));
            }
        }
    }
    Ok(files)
}

pub fn get_staged_rust_files(dir: &Path) -> Result<HashSet<PathBuf>> {
    let git_info = get_git_info(dir)
        .ok_or_else(|| NurseError::Git("Not inside a git repository".to_string()))?;

    let staged = run_git(
        dir,
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
    )?;

    let mut files = HashSet::new();
    for line in staged.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with(".rs") {
            let full = git_info.repo_root.join(trimmed);
            if full.is_file() {
                files.insert(normalize_path(std::fs::canonicalize(&full).unwrap_or(full)));
            }
        }
    }
    Ok(files)
}

/// Parses `git diff -U0` hunk headers into inclusive `(start_line, end_line)` ranges per relative file path.
pub fn get_changed_line_ranges(
    dir: &Path,
    base_branch: &str,
) -> Result<HashMap<String, Vec<(usize, usize)>>> {
    validate_git_ref(base_branch)?;
    let merge_base = run_git(dir, &["merge-base", base_branch, "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| base_branch.to_string());
    validate_git_ref(&merge_base)?;

    let diff_out = run_git(
        dir,
        &["diff", "-U0", "--diff-filter=ACMR", &merge_base, "--"],
    )?;
    let mut ranges: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut current_file: Option<String> = None;

    for line in diff_out.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            let trimmed = path.trim();
            if trimmed.ends_with(".rs") {
                current_file = Some(trimmed.replace('\\', "/"));
            } else {
                current_file = None;
            }
        } else if line.starts_with("@@ ") {
            if let Some(ref file) = current_file {
                if let Some((start, count)) = parse_hunk_new_range(line) {
                    if count > 0 {
                        ranges
                            .entry(file.clone())
                            .or_default()
                            .push((start, start + count - 1));
                    }
                }
            }
        }
    }

    Ok(ranges)
}

fn parse_hunk_new_range(header: &str) -> Option<(usize, usize)> {
    // Format: @@ -old_start[,old_count] +new_start[,new_count] @@
    let plus_part = header.split('+').nth(1)?;
    let range_token = plus_part.split_whitespace().next()?;
    if let Some((start_s, count_s)) = range_token.split_once(',') {
        Some((start_s.parse().ok()?, count_s.parse().ok()?))
    } else {
        Some((range_token.parse().ok()?, 1))
    }
}

fn validate_git_ref(git_ref: &str) -> Result<()> {
    let trimmed = git_ref.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains('\0') {
        return Err(NurseError::Git(format!("Invalid git ref `{git_ref}`")));
    }
    Ok(())
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| NurseError::Git(format!("Failed to invoke git: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(NurseError::Git(stderr.trim().to_string()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}
