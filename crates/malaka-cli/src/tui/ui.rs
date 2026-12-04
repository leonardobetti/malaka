//! Pure `ratatui` rendering for the Malaka interactive TUI.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap,
};

use malaka_core::{AuthMode, HeaderInfo, OperationStage};

use crate::commands::{format_bytes, progress_percent};
use crate::tui::state::{
    AppState, BannerLevel, BrowseFocus, CompletionState, EntryKind, ErrorModalState, HeaderPreview,
    InspectDetailState, MaskMode, Mode, OperationKind, PassphraseField, PassphrasePromptState,
    ProcessingState, Screen,
};
use crate::tui::theme::{
    AMBER, BG_CANVAS, BG_HIGHLIGHT, BG_SURFACE, BORDER_MUTED, CYAN, EMERALD, INDIGO, ROSE,
    TEXT_INK, TEXT_MUTED, TEXT_PRIMARY, key_type_badge, rounded_block, strength_color,
};

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Renders the full TUI frame from `state`.
pub(crate) fn render(frame: &mut Frame<'_>, state: &mut AppState) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG_CANVAS)), area);

    let banner_height = u16::from(state.status_banner.is_some()) * 3;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),             // Top brand banner
            Constraint::Length(3),             // Mode tabs
            Constraint::Min(10),               // Main workspace
            Constraint::Length(banner_height), // Optional status banner
            Constraint::Length(2),             // Footer keybindings
        ])
        .split(area);

    render_header_banner(frame, chunks[0]);
    render_mode_tabs(frame, chunks[1], state);
    render_workspace(frame, chunks[2], state);
    if let Some(banner) = &state.status_banner {
        render_status_banner(frame, chunks[3], banner.level, &banner.text);
    }
    render_footer(
        frame,
        chunks[4],
        &state.screen,
        state.mode,
        state.browse_focus,
    );

    match &mut state.screen {
        Screen::Completed(done) => render_completion_modal(frame, area, done),
        Screen::ErrorModal(err) => render_error_modal(frame, area, err),
        _ => {}
    }
}

fn render_header_banner(frame: &mut Frame<'_>, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(INDIGO))
        .style(Style::default().bg(BG_SURFACE));

    let line = Line::from(vec![
        Span::styled(
            " ◆ MALAKA ",
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "Offline .mlk Vault",
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "  •  Argon2id + XChaCha20-Poly1305  ",
            Style::default().fg(TEXT_MUTED),
        ),
        Span::styled(
            format!("v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(INDIGO).add_modifier(Modifier::BOLD),
        ),
    ]);

    let paragraph = Paragraph::new(line).block(block).alignment(Alignment::Left);
    frame.render_widget(paragraph, area);
}

fn render_mode_tabs(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(area);

    for (idx, mode) in Mode::ALL.iter().enumerate() {
        let col = cols[idx];
        state.tab_areas[idx] = Some(col);
        let is_active = state.mode == *mode;
        let accent = match mode {
            Mode::Encrypt => INDIGO,
            Mode::Decrypt => EMERALD,
            Mode::Inspect => CYAN,
        };
        let border_color = if is_active { accent } else { BORDER_MUTED };
        let title_style = if is_active {
            Style::default().fg(accent).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT_MUTED)
        };
        let bg = if is_active { BG_HIGHLIGHT } else { BG_SURFACE };

        let tab = Paragraph::new(Line::from(vec![
            Span::styled(
                format!("[{}] ", idx + 1),
                Style::default().fg(if is_active { accent } else { TEXT_MUTED }),
            ),
            Span::styled(mode.label(), title_style),
        ]))
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(border_color))
                .style(Style::default().bg(bg)),
        );
        frame.render_widget(tab, col);
    }
}

fn render_workspace(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    match &state.screen {
        Screen::Browse | Screen::Completed(_) | Screen::ErrorModal(_) => {
            render_browse(frame, area, state);
        }
        Screen::EnterPassphrase(prompt) => render_passphrase_prompt(frame, area, prompt),
        Screen::Processing(proc_state) => render_processing(frame, area, proc_state),
        Screen::InspectDetail(detail) => render_inspect_detail(frame, area, detail),
    }
}

fn render_browse(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    // Path bar / manual path editor.
    let path_border = if state.browse_focus == BrowseFocus::ManualPath {
        CYAN
    } else {
        BORDER_MUTED
    };
    let path_title = if state.browse_focus == BrowseFocus::ManualPath {
        "Manual Path (Enter to open, Esc to cancel)"
    } else {
        "Current Folder ([p] edit path)"
    };
    let path_text = if state.browse_focus == BrowseFocus::ManualPath {
        format!("{}_", state.manual_path)
    } else {
        state.current_dir.display().to_string()
    };
    let path_widget = Paragraph::new(Span::styled(
        path_text,
        Style::default().fg(if state.browse_focus == BrowseFocus::ManualPath {
            CYAN
        } else {
            TEXT_PRIMARY
        }),
    ))
    .block(rounded_block(path_title, path_border));
    frame.render_widget(path_widget, vertical[0]);

    // Main split: left file list, right live context / Key Type inspector.
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(vertical[1]);

    render_file_list(frame, panes[0], state);
    render_preview_pane(frame, panes[1], state);
}

fn render_file_list(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let items: Vec<ListItem<'_>> = state
        .entries
        .iter()
        .map(|entry| {
            let (tag, tag_style, name_style) = match entry.kind {
                EntryKind::ParentDir => (
                    "[UP] ",
                    Style::default().fg(TEXT_MUTED),
                    Style::default().fg(TEXT_MUTED),
                ),
                EntryKind::Directory => (
                    "[DIR]",
                    Style::default().fg(INDIGO).add_modifier(Modifier::BOLD),
                    Style::default().fg(TEXT_PRIMARY),
                ),
                EntryKind::File if entry.is_mlk => (
                    "[MLK]",
                    Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
                    Style::default().fg(CYAN),
                ),
                EntryKind::File => (
                    "[FIL]",
                    Style::default().fg(TEXT_MUTED),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            };

            let size_text = if entry.kind == EntryKind::File {
                format!("  ({})", format_bytes(entry.size_bytes))
            } else {
                String::new()
            };

            ListItem::new(Line::from(vec![
                Span::styled(format!("{tag} "), tag_style),
                Span::styled(&entry.name, name_style),
                Span::styled(size_text, Style::default().fg(TEXT_MUTED)),
            ]))
        })
        .collect();

    let border = if state.browse_focus == BrowseFocus::FileList {
        INDIGO
    } else {
        BORDER_MUTED
    };
    let list = List::new(items)
        .block(rounded_block("Files", border))
        .highlight_style(
            Style::default()
                .bg(BG_HIGHLIGHT)
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut list_state = ListState::default();
    if !state.entries.is_empty() {
        list_state.select(Some(state.selected_index));
    }
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_preview_pane(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    match &state.preview_header {
        Some(HeaderPreview::Valid { path, header }) => {
            render_valid_preview(frame, area, state.mode, path, header);
        }
        Some(HeaderPreview::Invalid { path, reason }) => {
            render_invalid_preview(frame, area, path, reason);
        }
        None => render_mode_help_preview(frame, area, state.mode),
    }
}

fn render_valid_preview(
    frame: &mut Frame<'_>,
    area: Rect,
    mode: Mode,
    path: &std::path::Path,
    header: &HeaderInfo,
) {
    let (badge_text, badge_style) = key_type_badge(header.auth_mode);
    let file_name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );

    let mut lines = vec![
        Line::from(vec![
            Span::styled("File:    ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                file_name,
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Key Type: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(badge_text, badge_style),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Version: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("v{}", header.version),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("KDF:     ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "{} ({}, t={}, p={})",
                    header.kdf_id,
                    format_bytes(u64::from(header.argon2_m_kib) * 1024),
                    header.argon2_t_cost,
                    header.argon2_p_cost
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("Cipher:  ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                header.cipher_id.to_string(),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("Chunk:   ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format_bytes(u64::from(header.chunk_size)),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(""),
    ];

    if header.auth_mode == AuthMode::Passphrase {
        let action_hint = match mode {
            Mode::Decrypt => "Press Enter to unlock with passphrase.",
            Mode::Inspect => "Press Enter for full container details.",
            Mode::Encrypt => "Already an .mlk file (switch to Decrypt/Inspect).",
        };
        lines.push(Line::from(Span::styled(
            action_hint,
            Style::default().fg(EMERALD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Reserved for Release 2 — unlock unsupported in v1.",
            Style::default().fg(AMBER),
        )));
    }

    let panel = Paragraph::new(lines)
        .block(rounded_block("Container Preview", CYAN))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn render_invalid_preview(frame: &mut Frame<'_>, area: Rect, path: &std::path::Path, reason: &str) {
    let file_name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let lines = vec![
        Line::from(vec![
            Span::styled("File: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(file_name, Style::default().fg(TEXT_PRIMARY)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Header Inspection Failed",
            Style::default().fg(ROSE).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(reason, Style::default().fg(TEXT_MUTED))),
    ];
    let panel = Paragraph::new(lines)
        .block(rounded_block("Container Preview", ROSE))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn render_mode_help_preview(frame: &mut Frame<'_>, area: Rect, mode: Mode) {
    let (title, accent, summary) = match mode {
        Mode::Encrypt => (
            "Encrypt Mode",
            INDIGO,
            vec![
                Line::from(Span::styled(
                    "Select a file or folder to lock into .mlk",
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "• Enter selects a file or opens a folder; Space locks a folder",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Hides original name & structure with smart auto-compression",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Max payload size: 1 GiB (collision-safe output naming)",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Original file or folder is NEVER modified or deleted",
                    Style::default().fg(EMERALD),
                )),
            ],
        ),
        Mode::Decrypt => (
            "Decrypt Mode",
            EMERALD,
            vec![
                Line::from(Span::styled(
                    "Select an .mlk file to inspect & unlock",
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "• Automatically inspects header & displays Key Type badge",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Restores original filename & exact bytes",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Original .mlk file stays untouched",
                    Style::default().fg(EMERALD),
                )),
            ],
        ),
        Mode::Inspect => (
            "Inspect Mode",
            CYAN,
            vec![
                Line::from(Span::styled(
                    "Select any .mlk file to inspect header",
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "• Reads 56-byte header without needing a passphrase",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Shows Key Type (Passphrase / FIDO2 USB / PIN)",
                    Style::default().fg(TEXT_MUTED),
                )),
                Line::from(Span::styled(
                    "• Shows Argon2id parameters, cipher & chunk size",
                    Style::default().fg(TEXT_MUTED),
                )),
            ],
        ),
    };
    let panel = Paragraph::new(summary)
        .block(rounded_block(title, accent))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn render_passphrase_prompt(frame: &mut Frame<'_>, area: Rect, prompt: &PassphrasePromptState) {
    let accent = match prompt.kind {
        OperationKind::Encrypt => INDIGO,
        OperationKind::Decrypt => EMERALD,
    };
    let title = match prompt.kind {
        OperationKind::Encrypt if prompt.dir_file_count.is_some() => {
            "Lock Folder — Passphrase & Strength"
        }
        OperationKind::Encrypt => "Lock File — Passphrase & Strength",
        OperationKind::Decrypt => "Unlock .mlk File — Enter Passphrase",
    };

    let outer = rounded_block(title, accent);
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints(if prompt.kind == OperationKind::Encrypt {
            vec![
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(1),
                Constraint::Length(5),
                Constraint::Min(1),
            ]
        } else {
            vec![
                Constraint::Length(4),
                Constraint::Length(3),
                Constraint::Length(1),
                Constraint::Min(1),
            ]
        })
        .split(inner);

    render_prompt_summary(frame, rows[0], prompt);
    render_secret_box(
        frame,
        rows[1],
        "Passphrase",
        prompt.passphrase.as_str(),
        prompt.mask,
        if prompt.active_field == PassphraseField::Primary {
            FieldFocus::Focused
        } else {
            FieldFocus::Unfocused
        },
    );

    if prompt.kind == OperationKind::Encrypt {
        render_secret_box(
            frame,
            rows[2],
            "Confirm Passphrase",
            prompt.confirm.as_str(),
            prompt.mask,
            if prompt.active_field == PassphraseField::Confirm {
                FieldFocus::Focused
            } else {
                FieldFocus::Unfocused
            },
        );
        render_mask_toggle(frame, rows[3], prompt.active_field, prompt.mask);
        render_strength_meter(frame, rows[4], prompt);
        render_inline_prompt_error(frame, rows[5], prompt.inline_error.as_deref());
    } else {
        render_mask_toggle(frame, rows[2], prompt.active_field, prompt.mask);
        render_inline_prompt_error(frame, rows[3], prompt.inline_error.as_deref());
    }
}

fn render_prompt_summary(frame: &mut Frame<'_>, area: Rect, prompt: &PassphrasePromptState) {
    match prompt.kind {
        OperationKind::Encrypt => {
            let preview = prompt
                .output_preview
                .as_ref()
                .map_or_else(String::new, |p| p.display().to_string());
            let input_summary = match prompt.dir_file_count {
                Some(count) => {
                    let noun = if count == 1 { "file" } else { "files" };
                    format!(
                        "{}  [DIR · {count} {noun} · {}]",
                        prompt.input_path.display(),
                        format_bytes(prompt.file_size)
                    )
                }
                None => format!(
                    "{} ({})",
                    prompt.input_path.display(),
                    format_bytes(prompt.file_size)
                ),
            };
            let summary = Paragraph::new(vec![
                Line::from(vec![
                    Span::styled("Input:  ", Style::default().fg(TEXT_MUTED)),
                    Span::styled(input_summary, Style::default().fg(TEXT_PRIMARY)),
                ]),
                Line::from(vec![
                    Span::styled("Output: ", Style::default().fg(TEXT_MUTED)),
                    Span::styled(preview, Style::default().fg(EMERALD)),
                ]),
            ]);
            frame.render_widget(summary, area);
        }
        OperationKind::Decrypt => {
            let mut lines = vec![Line::from(vec![
                Span::styled("File:     ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!(
                        "{} ({})",
                        prompt.input_path.display(),
                        format_bytes(prompt.file_size)
                    ),
                    Style::default().fg(CYAN),
                ),
            ])];
            if let Some(header) = &prompt.header_info {
                let (badge_text, badge_style) = key_type_badge(header.auth_mode);
                lines.push(Line::from(vec![
                    Span::styled("Key Type: ", Style::default().fg(TEXT_MUTED)),
                    Span::styled(badge_text, badge_style),
                    Span::styled(
                        format!(
                            "  •  {} ({}, t={}, p={})",
                            header.kdf_id,
                            format_bytes(u64::from(header.argon2_m_kib) * 1024),
                            header.argon2_t_cost,
                            header.argon2_p_cost
                        ),
                        Style::default().fg(TEXT_MUTED),
                    ),
                ]));
            }
            frame.render_widget(Paragraph::new(lines), area);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldFocus {
    Focused,
    Unfocused,
}

fn render_secret_box(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    secret: &str,
    mask: MaskMode,
    focus: FieldFocus,
) {
    let (border, cursor) = match focus {
        FieldFocus::Focused => (CYAN, "_"),
        FieldFocus::Unfocused => (BORDER_MUTED, ""),
    };
    let text_style = Style::default().fg(TEXT_PRIMARY);
    let widget = match mask {
        MaskMode::Visible => {
            // Borrow `secret` directly so no unzeroized heap String is allocated per frame.
            Paragraph::new(Line::from(vec![
                Span::styled(secret, text_style),
                Span::styled(cursor, text_style),
            ]))
        }
        MaskMode::Masked => {
            let bullets = "•".repeat(secret.chars().count());
            Paragraph::new(Line::from(vec![
                Span::styled(bullets, text_style),
                Span::styled(cursor, text_style),
            ]))
        }
    }
    .block(rounded_block(title, border));
    frame.render_widget(widget, area);
}

fn render_mask_toggle(
    frame: &mut Frame<'_>,
    area: Rect,
    active_field: PassphraseField,
    mask: MaskMode,
) {
    let label = match mask {
        MaskMode::Masked => "[ Mask: Hidden — Ctrl+R or Space to Reveal ]",
        MaskMode::Visible => "[ Mask: Visible — Ctrl+R or Space to Hide ]",
    };
    let style = if active_field == PassphraseField::MaskToggle {
        Style::default()
            .bg(BG_HIGHLIGHT)
            .fg(CYAN)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(TEXT_MUTED)
    };
    frame.render_widget(Paragraph::new(Span::styled(label, style)), area);
}

fn render_strength_meter(frame: &mut Frame<'_>, area: Rect, prompt: &PassphrasePromptState) {
    let score = prompt.strength.score;
    let color = strength_color(score);
    let filled_segments = usize::from(score.min(4));

    let mut seg_spans = vec![Span::styled("Strength: ", Style::default().fg(TEXT_MUTED))];
    for idx in 0..4 {
        let (glyph, seg_color) = if idx < filled_segments {
            ("████████ ", color)
        } else {
            ("░░░░░░░░ ", BORDER_MUTED)
        };
        seg_spans.push(Span::styled(glyph, Style::default().fg(seg_color)));
    }
    seg_spans.push(Span::styled(
        format!(
            "{} ({}/4, crack time: {})",
            prompt.strength.label, score, prompt.strength.crack_time_display
        ),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    ));

    let mut lines = vec![Line::from(seg_spans)];

    if !prompt.passphrase.is_empty() && score <= 1 {
        lines.push(Line::from(Span::styled(
            "Warning: Weak passphrase — consider adding unrelated words (not blocked).",
            Style::default().fg(AMBER),
        )));
    }
    if let Some(warning) = &prompt.strength.warning
        && !warning.is_empty()
    {
        lines.push(Line::from(Span::styled(
            format!("Note: {warning}"),
            Style::default().fg(TEXT_MUTED),
        )));
    }
    if let Some(first_hint) = prompt.strength.suggestions.first() {
        lines.push(Line::from(Span::styled(
            format!("Hint: {first_hint}"),
            Style::default().fg(TEXT_MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(rounded_block("Passphrase Strength (zxcvbn)", color))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_inline_prompt_error(frame: &mut Frame<'_>, area: Rect, error: Option<&str>) {
    if let Some(msg) = error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!("✖ {msg}"),
                Style::default().fg(ROSE).add_modifier(Modifier::BOLD),
            )),
            area,
        );
    }
}

fn render_processing(frame: &mut Frame<'_>, area: Rect, proc_state: &ProcessingState) {
    let title = match proc_state.kind {
        OperationKind::Encrypt if proc_state.input_path.is_dir() => "Encrypting Folder...",
        OperationKind::Encrypt => "Encrypting File...",
        OperationKind::Decrypt => "Decrypting .mlk File...",
    };
    let outer = rounded_block(title, INDIGO);
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .margin(2)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Min(1),
        ])
        .split(inner);

    let frame_idx = usize::try_from(proc_state.tick % 10).unwrap_or(0);
    let spinner = SPINNER_FRAMES[frame_idx];
    let stage_text = if proc_state.cancel_requested {
        "Cancelling & cleaning up temporary file..."
    } else {
        match proc_state.progress.stage {
            OperationStage::DerivingKey => "Deriving 256-bit key via Argon2id...",
            OperationStage::Encrypting => "Encrypting chunks with XChaCha20-Poly1305...",
            OperationStage::Decrypting => "Verifying & decrypting chunks...",
            OperationStage::Finalizing => "Syncing & committing output file atomically...",
            _ => "Working...",
        }
    };

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!("{spinner} "),
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                stage_text,
                Style::default()
                    .fg(if proc_state.cancel_requested {
                        AMBER
                    } else {
                        TEXT_PRIMARY
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ])),
        rows[0],
    );

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("File: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                proc_state.input_path.display().to_string(),
                Style::default().fg(CYAN),
            ),
            Span::styled(
                format!(
                    "  ({} / {})",
                    format_bytes(proc_state.progress.bytes_processed),
                    format_bytes(proc_state.progress.total_bytes)
                ),
                Style::default().fg(TEXT_MUTED),
            ),
        ])),
        rows[1],
    );

    let pct_u64 = if proc_state.progress.stage == OperationStage::DerivingKey {
        0
    } else {
        progress_percent(
            proc_state.progress.bytes_processed,
            proc_state.progress.total_bytes,
        )
    };
    let pct = u16::try_from(pct_u64).unwrap_or(100);
    let gauge = Gauge::default()
        .block(rounded_block("Progress", CYAN))
        .gauge_style(Style::default().fg(EMERALD).bg(BG_HIGHLIGHT))
        .percent(pct)
        .label(format!("{pct}%"));
    frame.render_widget(gauge, rows[2]);

    frame.render_widget(
        Paragraph::new(Span::styled(
            "Press Esc at any time to cancel safely and remove temporary files.",
            Style::default().fg(TEXT_MUTED),
        )),
        rows[3],
    );
}

fn render_inspect_detail(frame: &mut Frame<'_>, area: Rect, detail: &InspectDetailState) {
    let header: &HeaderInfo = &detail.header;
    let (badge_text, badge_style) = key_type_badge(header.auth_mode);
    let mut lines = vec![
        Line::from(vec![
            Span::styled("File:           ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                detail.file_path.display().to_string(),
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Key Type:       ", Style::default().fg(TEXT_MUTED)),
            Span::styled(badge_text, badge_style),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Format Version: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("{}", header.version),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("KDF:            ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "{} (m={} KiB, t={}, p={})",
                    header.kdf_id, header.argon2_m_kib, header.argon2_t_cost, header.argon2_p_cost
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("Cipher:         ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                header.cipher_id.to_string(),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("Chunk Size:     ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "{} bytes ({})",
                    header.chunk_size,
                    format_bytes(u64::from(header.chunk_size))
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(""),
    ];

    if header.auth_mode == AuthMode::Passphrase {
        lines.push(Line::from(Span::styled(
            "Press [d] to unlock this file with its passphrase, or [Enter / Esc] to go back.",
            Style::default().fg(EMERALD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "This Key Type is reserved for Release 2 and cannot be unlocked in v1. Press [Enter / Esc] to go back.",
            Style::default().fg(AMBER),
        )));
    }

    let panel = Paragraph::new(lines)
        .block(rounded_block("Inspect .mlk Container", CYAN))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn render_completion_modal(frame: &mut Frame<'_>, area: Rect, done: &mut CompletionState) {
    let modal = centered_rect(76, 13, area);
    frame.render_widget(Clear, modal);

    let title = match done.kind {
        OperationKind::Encrypt => "Encryption Complete",
        OperationKind::Decrypt => "Decryption Complete",
    };
    let block = rounded_block(title, EMERALD);
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(2), // Output path
            Constraint::Length(3), // Untouched reminder
            Constraint::Length(3), // OK button
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(vec![Line::from(vec![
            Span::styled("Output: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                done.output_path.display().to_string(),
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
        ])])
        .wrap(Wrap { trim: true }),
        rows[0],
    );

    let untouched_msg = if done.kind == OperationKind::Encrypt && done.input_path.is_dir() {
        "Original folder left untouched in its folder."
    } else {
        "Original file left untouched in its folder."
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                untouched_msg,
                Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                done.input_path.display().to_string(),
                Style::default().fg(TEXT_MUTED),
            )),
        ])
        .wrap(Wrap { trim: true }),
        rows[1],
    );

    let btn_area = centered_button_rect(rows[2], 24);
    done.ok_button_area = Some(btn_area);
    let ok_btn = Paragraph::new(Line::from(Span::styled(
        "  OK (Press Enter)  ",
        Style::default()
            .bg(EMERALD)
            .fg(TEXT_INK)
            .add_modifier(Modifier::BOLD),
    )))
    .alignment(Alignment::Center)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(EMERALD))
            .style(Style::default().bg(BG_SURFACE)),
    );
    frame.render_widget(ok_btn, btn_area);
}

fn render_error_modal(frame: &mut Frame<'_>, area: Rect, err: &mut ErrorModalState) {
    let modal = centered_rect(72, 11, area);
    frame.render_widget(Clear, modal);

    let block = rounded_block(&err.title, ROSE);
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([Constraint::Min(3), Constraint::Length(3)])
        .split(inner);

    frame.render_widget(
        Paragraph::new(Span::styled(
            &err.message,
            Style::default().fg(TEXT_PRIMARY),
        ))
        .wrap(Wrap { trim: true }),
        rows[0],
    );

    let btn_label = if err.retry.is_some() {
        " Retry (Enter) / Back (Esc) "
    } else {
        " OK (Enter) "
    };
    let btn_area = centered_button_rect(rows[1], 30);
    err.ok_button_area = Some(btn_area);
    let btn = Paragraph::new(Span::styled(
        btn_label,
        Style::default()
            .bg(ROSE)
            .fg(TEXT_INK)
            .add_modifier(Modifier::BOLD),
    ))
    .alignment(Alignment::Center)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(ROSE)),
    );
    frame.render_widget(btn, btn_area);
}

fn render_status_banner(frame: &mut Frame<'_>, area: Rect, level: BannerLevel, text: &str) {
    let (color, title) = match level {
        BannerLevel::Warning => (AMBER, "Notice"),
        BannerLevel::Error => (ROSE, "Error"),
    };
    let widget = Paragraph::new(Span::styled(text, Style::default().fg(color)))
        .block(rounded_block(title, color))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    screen: &Screen,
    mode: Mode,
    browse_focus: BrowseFocus,
) {
    let hints = match screen {
        Screen::Browse => match browse_focus {
            BrowseFocus::FileList if mode == Mode::Encrypt => {
                "[Tab / ←→] Switch  [↑↓] Move  [Enter] Open/Select  [Space] Lock Folder  [p] Path  [Esc/q] Quit"
            }
            BrowseFocus::FileList => {
                "[Tab / ←→] Switch  [↑↓] Move  [Enter] Select  [p] Path  [Esc/q] Quit"
            }
            BrowseFocus::ManualPath => "[Enter] Open Path  [Esc] Back to File List",
        },
        Screen::EnterPassphrase(_) => {
            "[Tab / ↑↓] Field  [Ctrl+R] Toggle Mask  [Enter] Confirm  [Esc] Back"
        }
        Screen::Processing(_) => "[Esc] Cancel & Remove Temporary File",
        Screen::Completed(_) => "[Enter / Click OK] Acknowledge & Return",
        Screen::ErrorModal(_) => "[Enter] Retry  [Esc] Back to Files",
        Screen::InspectDetail(_) => "[d] Decrypt (if Passphrase)  [Enter / Esc] Back",
    };

    let footer = Paragraph::new(Line::from(Span::styled(
        hints,
        Style::default().fg(TEXT_MUTED),
    )))
    .alignment(Alignment::Center)
    .style(Style::default().bg(BG_CANVAS));
    frame.render_widget(footer, area);
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let modal_height = height.min(area.height.saturating_sub(2)).max(5);
    let top_pad = area.height.saturating_sub(modal_height) / 2;
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(top_pad),
            Constraint::Length(modal_height),
            Constraint::Min(0),
        ])
        .split(area);

    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100_u16.saturating_sub(percent_x)) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100_u16.saturating_sub(percent_x)) / 2),
        ])
        .split(vertical[1]);
    horizontal[1]
}

fn centered_button_rect(area: Rect, width: u16) -> Rect {
    let w = width.min(area.width);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    Rect::new(x, area.y, w, area.height.min(3))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use malaka_core::{AuthMode, HeaderInfo};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::tui::state::SelectionOrigin;

    fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_browse_passphrase_meter_key_type_badge_and_completion_modal() {
        let dir = std::env::temp_dir().join(format!("malaka-tui-render-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create render test dir");

        let sample = dir.join("hello.txt");
        fs::write(&sample, b"hello world").expect("write sample");
        let mlk = dir.join("secret.mlk");
        fs::write(
            &mlk,
            HeaderInfo::new_v1_passphrase([1; 16], [2; 16]).to_bytes(),
        )
        .expect("write mlk");
        let fido = dir.join("fido.mlk");
        fs::write(
            &fido,
            HeaderInfo::with_params(AuthMode::Fido2, 65_536, 3, 4, 65_536, [3; 16], [4; 16])
                .expect("fido")
                .to_bytes(),
        )
        .expect("write fido");

        let mut terminal = Terminal::new(TestBackend::new(100, 32)).expect("test backend");
        let mut state = AppState::new(dir.clone());

        // Render Browse screen.
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw browse");
        let screen_txt = buffer_to_string(&terminal);
        assert!(screen_txt.contains("MALAKA"));
        assert!(screen_txt.contains("Encrypt"));
        assert!(screen_txt.contains("Decrypt"));
        assert!(screen_txt.contains("Inspect"));

        // Enter Encrypt passphrase prompt & type passphrase -> renders zxcvbn meter.
        state.open_or_select_path(&sample, SelectionOrigin::FilePicker);
        for ch in "correct-horse-battery-staple".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw encrypt prompt");
        let prompt_txt = buffer_to_string(&terminal);
        assert!(prompt_txt.contains("Passphrase Strength (zxcvbn)"));
        assert!(prompt_txt.contains("Ctrl+R"));

        // Switch to Decrypt on secret.mlk -> renders Passphrase Key Type badge.
        state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        state.set_mode(Mode::Decrypt);
        state.open_or_select_path(&mlk, SelectionOrigin::FilePicker);
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw decrypt prompt");
        let decrypt_txt = buffer_to_string(&terminal);
        assert!(decrypt_txt.contains("Passphrase"));
        assert!(decrypt_txt.contains("Argon2id"));

        // Inspect FIDO2 file -> renders FIDO2 USB (R2) badge.
        state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        state.set_mode(Mode::Inspect);
        state.open_or_select_path(&fido, SelectionOrigin::FilePicker);
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw fido inspect");
        let inspect_txt = buffer_to_string(&terminal);
        assert!(inspect_txt.contains("FIDO2 USB (R2)"));

        // Completion modal renders OK button & untouched reminder.
        state.screen = Screen::Completed(CompletionState {
            kind: OperationKind::Encrypt,
            input_path: sample,
            output_path: PathBuf::from("hello.mlk"),
            ok_button_area: None,
        });
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw completion modal");
        let modal_txt = buffer_to_string(&terminal);
        assert!(modal_txt.contains("Original file left untouched in its folder."));
        assert!(modal_txt.contains("OK (Press Enter)"));

        let _ = fs::remove_dir_all(&dir);
    }
}
