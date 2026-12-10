use crate::agent_prompt::{build_agent_prompt, copy_to_clipboard};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use rust_nurse_core::brand::{APP_NAME, DEFAULT_WORKFLOW_FILENAME};
use rust_nurse_core::{
    Category, Diagnostic, ProjectInfo, ScoreResult, Severity, compute_potential_score,
};
use rust_nurse_rules::find_rule;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

const ACTION_COUNT: usize = 3;

struct RuleGroup<'a> {
    title: String,
    severity: Severity,
    sites: Vec<&'a Diagnostic>,
}

pub fn run_tui(
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: &ScoreResult,
) -> io::Result<()> {
    let groups = build_rule_groups(diagnostics);

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_event_loop(&mut terminal, project, diagnostics, score, &groups);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn build_rule_groups<'a>(diagnostics: &'a [Diagnostic]) -> Vec<RuleGroup<'a>> {
    let mut map: BTreeMap<(Category, String), Vec<&'a Diagnostic>> = BTreeMap::new();
    for d in diagnostics {
        map.entry((d.category, d.full_rule_id()))
            .or_default()
            .push(d);
    }

    map.into_iter()
        .map(|((_, _), sites)| {
            let first = sites[0];
            let severity = if sites.iter().any(|s| s.severity == Severity::Error) {
                Severity::Error
            } else {
                Severity::Warning
            };
            let title = first.title.clone().unwrap_or_else(|| first.rule.clone());
            RuleGroup {
                title,
                severity,
                sites,
            }
        })
        .collect()
}

fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: &ScoreResult,
    groups: &[RuleGroup<'_>],
) -> io::Result<()> {
    let mut cursor_idx: usize = 0; // 0..groups.len() = diagnostics, groups.len()..+ACTION_COUNT = actions
    let mut site_idx: usize = 0;
    let mut action_status: Option<(String, bool)> = None;
    let total_rows = groups.len() + ACTION_COUNT;

    loop {
        terminal.draw(|frame| {
            let area = frame.area();
            draw_inspector(
                frame,
                area,
                project,
                diagnostics,
                score,
                groups,
                cursor_idx,
                site_idx,
                action_status.as_ref(),
            );
        })?;

        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Tab => {
                    cursor_idx = if cursor_idx < groups.len() {
                        groups.len()
                    } else {
                        0
                    };
                    site_idx = 0;
                }
                KeyCode::Enter => {
                    if cursor_idx >= groups.len() {
                        match cursor_idx - groups.len() {
                            0 => {
                                let prompt = build_agent_prompt(project, diagnostics, Some(score));
                                action_status = Some(match copy_to_clipboard(&prompt) {
                                    Ok(()) => {
                                        ("✔ Copied agent fix prompt to clipboard".to_string(), true)
                                    }
                                    Err(e) => (format!("✖ Clipboard failed: {e}"), false),
                                });
                            }
                            1 => {
                                let msg = install_ci_workflow(&project.workspace_root);
                                let ok = msg.starts_with('✔');
                                action_status = Some((msg, ok));
                            }
                            _ => break,
                        }
                    }
                }
                KeyCode::Char('p') => {
                    let prompt = build_agent_prompt(project, diagnostics, Some(score));
                    action_status = Some(match copy_to_clipboard(&prompt) {
                        Ok(()) => ("✔ Copied agent fix prompt to clipboard".to_string(), true),
                        Err(e) => (format!("✖ Clipboard failed: {e}"), false),
                    });
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    action_status = None;
                    if cursor_idx > 0 {
                        cursor_idx -= 1;
                        site_idx = 0;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    action_status = None;
                    if cursor_idx + 1 < total_rows {
                        cursor_idx += 1;
                        site_idx = 0;
                    }
                }
                KeyCode::Left | KeyCode::Char('h') => {
                    action_status = None;
                    site_idx = site_idx.saturating_sub(1);
                }
                KeyCode::Right | KeyCode::Char('l') => {
                    action_status = None;
                    if let Some(g) = groups.get(cursor_idx) {
                        if site_idx + 1 < g.sites.len() {
                            site_idx += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn score_color(score: u32) -> Color {
    match score {
        85..=100 => Color::Green,
        65..=84 => Color::Yellow,
        _ => Color::Red,
    }
}

fn draw_header(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: &ScoreResult,
) {
    let color = score_color(score.score);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(16), Constraint::Min(20)])
        .split(area);

    // Ferris-Nurse Crab logo
    let crab = Paragraph::new(vec![
        Line::from(Span::styled("   _~^~^~_   ", Style::default().fg(color))),
        Line::from(vec![
            Span::styled(" \\) / ", Style::default().fg(color)),
            Span::styled(
                "+",
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" \\ (/ ", Style::default().fg(color)),
        ]),
        Line::from(Span::styled("   '_   _'   ", Style::default().fg(color))),
    ]);
    frame.render_widget(crab, cols[0]);

    let width = 32usize;
    let score_usize = usize::try_from(score.score).unwrap_or(0);
    let filled = ((score_usize * width) / 100).min(width);
    let potential = compute_potential_score(diagnostics, project.source_file_count);
    let potential_usize = usize::try_from(potential).unwrap_or(0);
    let potential_end = ((potential_usize * width) / 100).min(width).max(filled);
    let potential_gain = potential_end.saturating_sub(filled);
    let empty = width.saturating_sub(potential_end);
    let bar = Line::from(vec![
        Span::styled("█".repeat(filled), Style::default().fg(color)),
        Span::styled(
            "▒".repeat(potential_gain),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled("░".repeat(empty), Style::default().fg(Color::DarkGray)),
    ]);

    let info = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(
                format!("{} / 100 {}", score.score, score.label),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ·  {}", project.name),
                Style::default().fg(Color::Gray),
            ),
        ]),
        bar,
        Line::from(Span::styled(
            format!("{APP_NAME} v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::DarkGray),
        )),
    ]);
    frame.render_widget(info, cols[1]);
}

#[allow(clippy::too_many_arguments)]
fn draw_inspector(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    project: &ProjectInfo,
    diagnostics: &[Diagnostic],
    score: &ScoreResult,
    groups: &[RuleGroup<'_>],
    cursor_idx: usize,
    site_idx: usize,
    action_status: Option<&(String, bool)>,
) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(4),
            Constraint::Percentage(36),
            Constraint::Percentage(64),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(frame, outer[0], project, diagnostics, score);

    // Top: clean minimal issue list + selectable actions at bottom
    let mut list_items: Vec<ListItem> = groups
        .iter()
        .enumerate()
        .map(|(idx, g)| {
            let (icon, sev_color) = match g.severity {
                Severity::Error => ("×", Color::Red),
                Severity::Warning => ("!", Color::Yellow),
            };
            let selected = idx == cursor_idx;
            let cursor = if selected { "› " } else { "  " };
            let title_style = if selected {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let count = if g.sites.len() > 1 {
                format!(" ×{}", g.sites.len())
            } else {
                String::new()
            };
            let first = g.sites[0];
            ListItem::new(Line::from(vec![
                Span::styled(cursor, Style::default().fg(Color::Cyan)),
                Span::styled(format!("{icon} "), Style::default().fg(sev_color)),
                Span::styled(g.title.clone(), title_style),
                Span::styled(count, Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("  {}:{}", first.file_path, first.line),
                    Style::default().fg(Color::DarkGray),
                ),
            ]))
        })
        .collect();

    let action_labels = ["Copy prompt for agent", "Add to GitHub Actions", "Quit"];
    for (a_idx, label) in action_labels.iter().enumerate() {
        let row_idx = groups.len() + a_idx;
        let selected = row_idx == cursor_idx;
        let cursor = if selected { "› " } else { "  " };
        let style = if selected {
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        list_items.push(ListItem::new(Line::from(vec![
            Span::styled(cursor, Style::default().fg(Color::Green)),
            Span::styled(format!("→ {label}"), style),
        ])));
    }

    let top_list = List::new(list_items).block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    let mut list_state = ListState::default();
    list_state.select(Some(cursor_idx));
    frame.render_stateful_widget(top_list, outer[1], &mut list_state);

    // Bottom: clean borderless detail view (or clean summary when on actions)
    if let Some(group) = groups.get(cursor_idx) {
        let diag = group.sites.get(site_idx).unwrap_or(&group.sites[0]);
        let (icon, sev_color) = match diag.severity {
            Severity::Error => ("×", Color::Red),
            Severity::Warning => ("!", Color::Yellow),
        };
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(""));
        let mut header_spans = vec![
            Span::styled(format!("{icon} "), Style::default().fg(sev_color)),
            Span::styled(
                group.title.clone(),
                Style::default().fg(sev_color).add_modifier(Modifier::BOLD),
            ),
        ];
        if group.sites.len() > 1 {
            header_spans.push(Span::styled(
                format!("  ({}/{})", site_idx + 1, group.sites.len()),
                Style::default().fg(Color::DarkGray),
            ));
        }
        lines.push(Line::from(header_spans));
        lines.push(Line::from(Span::styled(
            format!(
                "  {} · {} · {}:{}:{}",
                diag.category.as_str(),
                diag.severity.as_str(),
                diag.file_path,
                diag.line,
                diag.column,
            ),
            Style::default().fg(Color::DarkGray),
        )));
        lines.push(Line::from(""));

        lines.push(Line::from(vec![
            Span::styled("  Impact  ", Style::default().fg(Color::Cyan)),
            Span::raw(diag.category.impact()),
        ]));

        let why_text = find_rule(&diag.rule)
            .map(|m| format!("{} {}", diag.message, m.recommendation))
            .unwrap_or_else(|| diag.message.clone());
        lines.push(Line::from(vec![
            Span::styled("  Why     ", Style::default().fg(Color::Cyan)),
            Span::raw(why_text),
        ]));
        lines.push(Line::from(""));

        lines.extend(build_tui_code_frame(
            &project.workspace_root,
            &diag.file_path,
            diag.line,
            diag.column,
        ));
        lines.push(Line::from(""));

        lines.push(Line::from(vec![
            Span::styled("  Fix     ", Style::default().fg(Color::Green)),
            Span::raw(diag.help.clone()),
        ]));

        let detail = Paragraph::new(lines).wrap(Wrap { trim: false });
        frame.render_widget(detail, outer[2]);
    } else {
        let action_idx = cursor_idx.saturating_sub(groups.len());
        let desc = match action_idx {
            0 => {
                "Copies a prioritized markdown fix prompt (P0-P3) to your clipboard for Claude Code, Cursor, Codex, or Antigravity."
            }
            1 => "Creates .github/workflows/rust-nurse.yml to scan pull requests automatically.",
            _ => "Exit rust-nurse.",
        };
        let mut lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                format!("  Press Enter: {}", action_labels[action_idx]),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                format!("  {desc}"),
                Style::default().fg(Color::Gray),
            )),
        ];
        if groups.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "  ✔ No issues found across {} files.",
                    project.source_file_count
                ),
                Style::default().fg(Color::Green),
            )));
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), outer[2]);
    }

    let errors = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    let warnings = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();

    let status = if let Some((msg, ok)) = action_status {
        Line::from(Span::styled(
            msg.clone(),
            Style::default().fg(if *ok { Color::Green } else { Color::Red }),
        ))
    } else {
        Line::from(vec![
            Span::styled(
                format!("{errors} errors  "),
                Style::default().fg(Color::Red),
            ),
            Span::styled(
                format!("{warnings} warnings  "),
                Style::default().fg(Color::Yellow),
            ),
            Span::styled(
                "·  ↑/↓ move  ←/→ site  Tab actions  Enter select  q quit",
                Style::default().fg(Color::DarkGray),
            ),
        ])
    };
    frame.render_widget(Paragraph::new(status), outer[3]);
}

fn build_tui_code_frame(
    workspace_root: &Path,
    rel_path: &str,
    target_line: usize,
    target_col: usize,
) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    if target_line == 0 {
        return out;
    }
    let full = workspace_root.join(rel_path);
    let Ok(content) = fs::read_to_string(&full).or_else(|_| fs::read_to_string(rel_path)) else {
        return out;
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = target_line.saturating_sub(1).max(1);
    let end = (target_line + 1).min(lines.len());
    for ln in start..=end {
        if let Some(text) = lines.get(ln - 1) {
            if ln == target_line {
                out.push(Line::from(vec![
                    Span::styled(
                        "  > ",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("{ln:>4} | "), Style::default().fg(Color::Gray)),
                    Span::raw((*text).to_string()),
                ]));
                let pad = " ".repeat(target_col.saturating_sub(1).min(text.len()));
                out.push(Line::from(vec![
                    Span::styled("         | ", Style::default().fg(Color::DarkGray)),
                    Span::styled(
                        format!("{pad}^"),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                ]));
            } else {
                out.push(Line::from(vec![
                    Span::styled(
                        format!("    {ln:>4} | "),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled((*text).to_string(), Style::default().fg(Color::DarkGray)),
                ]));
            }
        }
    }
    out
}

fn install_ci_workflow(workspace_root: &Path) -> String {
    let wf_dir = workspace_root.join(".github").join("workflows");
    if let Err(e) = fs::create_dir_all(&wf_dir) {
        return format!("Failed to create .github/workflows: {e}");
    }
    let wf_path = wf_dir.join(DEFAULT_WORKFLOW_FILENAME);
    let workflow = format!(
        r#"name: {APP_NAME}

on:
  pull_request:
  push:
    branches: [main]

jobs:
  {APP_NAME}:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - name: Install {APP_NAME}
        run: cargo install {APP_NAME}
      - name: Run {APP_NAME}
        run: {APP_NAME} --scope changed --base ${{{{ github.base_ref || 'main' }}}}
"#
    );
    match fs::write(&wf_path, workflow) {
        Ok(_) => format!("✔ Created {}", wf_path.display()),
        Err(e) => format!("Failed to write workflow: {e}"),
    }
}
