//! Vivid Bubble Tea-inspired dark palette and styling helpers for the Malaka TUI.

use malaka_core::AuthMode;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders};

/// Deep obsidian-indigo canvas background.
pub(crate) const BG_CANVAS: Color = Color::Rgb(15, 17, 26);

/// Elevated panel surface background.
pub(crate) const BG_SURFACE: Color = Color::Rgb(23, 26, 40);

/// Focused row or active chip background.
pub(crate) const BG_HIGHLIGHT: Color = Color::Rgb(37, 42, 68);

/// Subtle muted panel border color.
pub(crate) const BORDER_MUTED: Color = Color::Rgb(62, 70, 108);

/// Primary indigo brand accent.
pub(crate) const INDIGO: Color = Color::Rgb(129, 140, 248);

/// Cyan informational and path accent.
pub(crate) const CYAN: Color = Color::Rgb(34, 211, 238);

/// Emerald success and Passphrase badge accent.
pub(crate) const EMERALD: Color = Color::Rgb(52, 211, 153);

/// Amber warning and PIN badge accent.
pub(crate) const AMBER: Color = Color::Rgb(251, 191, 36);

/// Rose error, weak-passphrase, and FIDO2 badge accent.
pub(crate) const ROSE: Color = Color::Rgb(251, 113, 133);

/// Crisp primary foreground text.
pub(crate) const TEXT_PRIMARY: Color = Color::Rgb(238, 242, 255);

/// Secondary muted text.
pub(crate) const TEXT_MUTED: Color = Color::Rgb(148, 163, 184);

/// High-contrast dark ink for bright pill badges.
pub(crate) const TEXT_INK: Color = Color::Rgb(15, 17, 26);

/// Builds a rounded panel block with consistent padding and border color.
pub(crate) fn rounded_block(title: &str, border_color: Color) -> Block<'_> {
    Block::default()
        .title(format!(" {title} "))
        .title_style(
            Style::default()
                .fg(border_color)
                .add_modifier(Modifier::BOLD),
        )
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_SURFACE).fg(TEXT_PRIMARY))
}

/// Returns the styled Key Type badge text and pill style for an [`AuthMode`].
pub(crate) fn key_type_badge(mode: AuthMode) -> (&'static str, Style) {
    match mode {
        AuthMode::Passphrase => (
            " Passphrase ",
            Style::default()
                .bg(EMERALD)
                .fg(TEXT_INK)
                .add_modifier(Modifier::BOLD),
        ),
        AuthMode::Pin => (
            " PIN (R2) ",
            Style::default()
                .bg(AMBER)
                .fg(TEXT_INK)
                .add_modifier(Modifier::BOLD),
        ),
        AuthMode::Fido2 => (
            " FIDO2 USB (R2) ",
            Style::default()
                .bg(ROSE)
                .fg(TEXT_INK)
                .add_modifier(Modifier::BOLD),
        ),
        _ => (
            " Unknown ",
            Style::default()
                .bg(BORDER_MUTED)
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

/// Maps a `zxcvbn` score (`0..=4`) to its vibrant strength meter color.
pub(crate) const fn strength_color(score: u8) -> Color {
    match score {
        0 | 1 => ROSE,
        2 => AMBER,
        3 => EMERALD,
        _ => CYAN,
    }
}
