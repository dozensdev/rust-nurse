use colored::Colorize;
use rust_nurse_core::brand::APP_NAME;
use std::fs;
use std::path::Path;

const SKILL_MD: &str = include_str!("../../../skills/rust-nurse/SKILL.md");
const EXPLAIN_MD: &str = include_str!("../../../skills/rust-nurse/references/explain.md");

const AGENT_TARGETS: &[(&str, &str)] = &[
    ("Claude Code", ".claude"),
    ("Cursor", ".cursor"),
    ("Codex / Agents", ".agents"),
    ("OpenCode", ".opencode"),
];

pub fn install_agent_skills_and_hook(dry_run: bool, no_hook: bool) -> i32 {
    let detected: Vec<(&str, &str)> = AGENT_TARGETS
        .iter()
        .copied()
        .filter(|(_, dir)| Path::new(dir).is_dir())
        .collect();

    let targets: Vec<(&str, &str)> = if detected.is_empty() {
        AGENT_TARGETS.to_vec()
    } else {
        detected
    };

    for (agent_name, base_dir) in targets {
        let skill_dir = Path::new(base_dir).join("skills").join(APP_NAME);
        let refs_dir = skill_dir.join("references");
        let skill_path = skill_dir.join("SKILL.md");
        let explain_path = refs_dir.join("explain.md");

        if dry_run {
            println!(
                "  [dry-run] Would write {} skill -> {}",
                agent_name,
                skill_path.display()
            );
            println!(
                "  [dry-run] Would write {} reference -> {}",
                agent_name,
                explain_path.display()
            );
            continue;
        }
        if let Err(e) = fs::create_dir_all(&refs_dir) {
            eprintln!("Failed to create {}: {e}", refs_dir.display());
            return 1;
        }
        if let Err(e) = fs::write(&skill_path, SKILL_MD) {
            eprintln!("Failed to write {}: {e}", skill_path.display());
            return 1;
        }
        if let Err(e) = fs::write(&explain_path, EXPLAIN_MD) {
            eprintln!("Failed to write {}: {e}", explain_path.display());
            return 1;
        }
        println!(
            "{} Installed {} skill -> {}",
            "✔".green().bold(),
            agent_name,
            skill_path.display()
        );
    }

    if !no_hook {
        let hook_dir = Path::new(".git/hooks");
        if hook_dir.is_dir() {
            let hook_path = hook_dir.join("pre-commit");
            let script = format!("#!/bin/sh\n{APP_NAME} --staged --no-tui\n");
            if dry_run {
                println!(
                    "  [dry-run] Would write git pre-commit hook -> {}",
                    hook_path.display()
                );
            } else if hook_path.exists()
                && !fs::read_to_string(&hook_path)
                    .map(|c| c.contains(APP_NAME))
                    .unwrap_or(false)
            {
                println!(
                    "{} Existing custom pre-commit hook found at {}; skipping overwrite. Add `{APP_NAME} --staged --no-tui` manually.",
                    "!".yellow().bold(),
                    hook_path.display()
                );
            } else if let Err(e) = fs::write(&hook_path, script) {
                eprintln!("Failed to write pre-commit hook: {e}");
                return 1;
            } else {
                println!(
                    "{} Installed git pre-commit hook -> {}",
                    "✔".green().bold(),
                    hook_path.display()
                );
            }
        }
    }

    0
}
