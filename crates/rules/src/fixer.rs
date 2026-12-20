use rust_nurse_core::Diagnostic;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct FixSummary {
    pub files_modified: usize,
    pub fixes_applied: usize,
}

/// Applies safe, semantics-preserving mechanical fixes for supported rules.
pub fn apply_safe_fixes(workspace_root: &Path, diagnostics: &[Diagnostic]) -> FixSummary {
    let mut by_file: BTreeMap<&str, Vec<&Diagnostic>> = BTreeMap::new();
    for d in diagnostics {
        if matches!(d.rule.as_str(), "no-dbg-macro" | "no-vec-collect-len") {
            by_file.entry(d.file_path.as_str()).or_default().push(d);
        }
    }

    let Ok(canon_root) = fs::canonicalize(workspace_root) else {
        return FixSummary::default();
    };
    let mut summary = FixSummary::default();

    for (rel_path, diags) in by_file {
        let rel = Path::new(rel_path);
        if rel.is_absolute() {
            continue;
        }
        let full_path = workspace_root.join(rel);
        let Ok(canon_file) = fs::canonicalize(&full_path) else {
            continue;
        };
        if !canon_file.starts_with(&canon_root) {
            continue;
        }
        let Ok(original) = fs::read_to_string(&canon_file) else {
            continue;
        };

        // Preserve the file's line-ending style so fixing a CRLF file does not
        // rewrite every line and produce a whole-file diff.
        let line_sep = if original.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let trailing_newline = if original.ends_with("\r\n") {
            "\r\n"
        } else if original.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        let mut lines: Vec<String> = original.lines().map(String::from).collect();
        let mut file_fixes = 0usize;
        let mut delete_indices: Vec<usize> = Vec::new();

        for d in diags {
            if d.line == 0 {
                continue;
            }
            let idx = d.line - 1;
            let Some(line) = lines.get_mut(idx) else {
                continue;
            };

            let fixed = match d.rule.as_str() {
                "no-dbg-macro" => fix_dbg_macro_on_line(line),
                "no-vec-collect-len" => fix_vec_collect_len_on_line(line),
                _ => None,
            };

            if let Some(new_line) = fixed {
                if new_line.is_empty() {
                    // Statement removal (e.g. standalone `dbg!(x);`): drop the line.
                    delete_indices.push(idx);
                } else {
                    *line = new_line;
                }
                file_fixes += 1;
            }
        }

        if file_fixes > 0 {
            if !delete_indices.is_empty() {
                let del: std::collections::HashSet<usize> = delete_indices.into_iter().collect();
                let mut idx = 0usize;
                lines.retain(|_| {
                    let keep = !del.contains(&idx);
                    idx += 1;
                    keep
                });
            }
            let mut updated = lines.join(line_sep);
            updated.push_str(trailing_newline);
            if fs::write(&canon_file, updated).is_ok() {
                summary.files_modified += 1;
                summary.fixes_applied += file_fixes;
            }
        }
    }

    summary
}

fn fix_dbg_macro_on_line(line: &str) -> Option<String> {
    let start = line.find("dbg!(")?;
    let inner_start = start + "dbg!(".len();
    let rest = &line[inner_start..];
    let mut depth = 1usize;
    let mut close_offset = None;

    for (i, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close_offset = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }

    let close = close_offset?;
    let inner = rest[..close].trim();
    let after = &rest[close + 1..];

    // Standalone statement `dbg!(x);` -> remove the statement entirely
    // instead of leaving a pointless `x;` expression behind.
    if line[..start].trim().is_empty() && after.trim() == ";" {
        return Some(String::new());
    }

    Some(format!("{}{}{}", &line[..start], inner, after))
}

fn fix_vec_collect_len_on_line(line: &str) -> Option<String> {
    if line.contains(".collect::<Vec<_>>().len()") {
        return Some(line.replace(".collect::<Vec<_>>().len()", ".count()"));
    }
    if line.contains(".collect::<Vec<_>>().is_empty()") {
        return Some(line.replace(".collect::<Vec<_>>().is_empty()", ".next().is_none()"));
    }
    None
}
