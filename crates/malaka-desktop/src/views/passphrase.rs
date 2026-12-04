//! Passphrase entry form, live 4-segment `zxcvbn` strength meter, and Decrypt key-type gating.

use gpui::{Context, Div, Entity, FocusHandle, FontWeight, div, prelude::*, px};

use crate::app::MalakaApp;
use crate::input::PassphraseInput;
use crate::state::{
    AppState, FlowPhase, KeyTypeBadge, OperationMode, SelectedFileInfo, SelectedFileKind,
    StrengthSummary,
};
use crate::theme::{self, ThemePalette};
use crate::views::dropzone::render_error_banner;

/// Renders the passphrase section when a file is in [`FlowPhase::Ready`].
pub(crate) fn render_passphrase_section(
    state: &AppState,
    file: &SelectedFileInfo,
    passphrase_input: &Entity<PassphraseInput>,
    confirm_input: &Entity<PassphraseInput>,
    submit_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    let mut container = div().flex().flex_col().gap_4();

    match (state.mode, &file.kind) {
        (
            OperationMode::Encrypt,
            SelectedFileKind::PlainForEncrypt { .. } | SelectedFileKind::DirectoryForEncrypt { .. },
        ) => {
            container = container
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(field_label("Passphrase", palette))
                        .child(passphrase_input.clone()),
                )
                .child(render_strength_meter(&state.strength, palette))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(field_label("Confirm Passphrase", palette))
                                .when(
                                    state.has_confirm_passphrase && !state.passphrases_match,
                                    |row| {
                                        row.child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(palette.semantic_rose)
                                                .child("Passphrases do not match"),
                                        )
                                    },
                                )
                                .when(
                                    state.has_confirm_passphrase
                                        && state.has_passphrase
                                        && state.passphrases_match,
                                    |row| {
                                        row.child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(palette.semantic_emerald)
                                                .child("Match"),
                                        )
                                    },
                                ),
                        )
                        .child(confirm_input.clone()),
                );
        }
        (OperationMode::Decrypt, SelectedFileKind::MlkForDecrypt { key_type, .. }) => {
            if let Some(notice) = key_type.unsupported_notice() {
                container =
                    container.child(render_unsupported_key_notice(*key_type, notice, palette));
            } else {
                container = container.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(field_label("Passphrase", palette))
                        .child(passphrase_input.clone()),
                );
            }
        }
        (OperationMode::Decrypt, SelectedFileKind::InvalidForDecrypt { .. }) => {
            container = container.child(
                div()
                    .px_3p5()
                    .py_2p5()
                    .rounded(theme::RADIUS_MAX)
                    .border_1()
                    .border_color(palette.border_hairline)
                    .bg(palette.bg_inset)
                    .text_xs()
                    .text_color(palette.text_secondary)
                    .child(
                        "Select a valid .mlk container to unlock, or switch to Encrypt mode above.",
                    ),
            );
        }
        _ => {}
    }

    if matches!(state.phase, FlowPhase::Ready(_)) {
        if let Some(err) = state.inline_error.as_deref() {
            container = container.child(render_error_banner(err, palette));
        }
    }

    container.child(render_submit_row(state, submit_focus, palette, cx))
}

fn field_label(text: &'static str, palette: &'static ThemePalette) -> Div {
    div()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(palette.text_secondary)
        .child(text)
}

fn render_strength_meter(strength: &StrengthSummary, palette: &'static ThemePalette) -> Div {
    let lit = strength.lit_segments();
    let active_color = match strength.score {
        0 | 1 => palette.semantic_rose,
        2 => palette.semantic_amber,
        3 => palette.accent_blue,
        _ => palette.semantic_emerald,
    };

    let segments = (1..=4_u8).map(|idx| {
        let color = if strength.has_input && idx <= lit {
            active_color
        } else {
            palette.border_hairline
        };
        div().flex_1().h(px(5.0)).rounded(px(2.0)).bg(color)
    });

    let right_caption = if strength.has_input {
        if strength.crack_time_display.is_empty() {
            strength.label.to_owned()
        } else {
            format!("{} · {}", strength.label, strength.crack_time_display)
        }
    } else {
        strength.label.to_owned()
    };

    let right_color = if strength.has_input {
        active_color
    } else {
        palette.text_muted
    };

    let mut wrapper = div()
        .p_3()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_hairline)
        .bg(palette.bg_inset)
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(palette.text_secondary)
                        .child("Passphrase Strength"),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(right_color)
                        .child(right_caption),
                ),
        )
        .child(div().flex().items_center().gap_1p5().children(segments));

    if strength.is_weak_warning() {
        let mut detail_parts = Vec::new();
        if let Some(warning) = &strength.warning {
            if !warning.is_empty() {
                detail_parts.push(warning.clone());
            }
        }
        if let Some(first_suggestion) = strength.suggestions.first() {
            detail_parts.push(first_suggestion.clone());
        }
        let body = if detail_parts.is_empty() {
            "Weak passphrase. Consider adding more random words; you can still proceed.".to_owned()
        } else {
            format!("{} (You can still proceed.)", detail_parts.join(" "))
        };
        wrapper = wrapper.child(
            div()
                .px_2p5()
                .py_2()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.semantic_amber)
                .bg(palette.semantic_amber_muted)
                .text_xs()
                .text_color(palette.text_primary)
                .child(body),
        );
    } else if strength.has_input {
        if let Some(first) = strength.suggestions.first() {
            wrapper = wrapper.child(
                div()
                    .text_xs()
                    .text_color(palette.text_muted)
                    .child(first.clone()),
            );
        }
    }

    wrapper
}

fn render_unsupported_key_notice(
    key_type: KeyTypeBadge,
    notice: &'static str,
    palette: &'static ThemePalette,
) -> Div {
    div()
        .p_3p5()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.semantic_amber)
        .bg(palette.semantic_amber_muted)
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.semantic_amber)
                .child(format!("{key_type} unlock requires Release 2")),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_primary)
                .child(notice),
        )
}

fn render_submit_row(
    state: &AppState,
    submit_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    let enabled = state.can_submit();
    let label = state.action_label();

    let mut button = div()
        .id("primary-submit-btn")
        .track_focus(submit_focus)
        .focus_visible(move |style| style.border_color(palette.text_primary))
        .w_full()
        .h(px(42.0))
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .flex()
        .items_center()
        .justify_center()
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .child(label);

    if enabled {
        button = button
            .border_color(palette.accent_blue)
            .bg(palette.accent_blue)
            .text_color(palette.text_on_accent)
            .cursor_pointer()
            .hover(move |style| {
                style
                    .bg(palette.accent_blue_hover)
                    .border_color(palette.accent_blue_hover)
            })
            .on_click(cx.listener(|this, _, window, cx| {
                this.submit(window, cx);
            }));
    } else {
        button = button
            .border_color(palette.border_hairline)
            .bg(palette.bg_interactive)
            .text_color(palette.text_muted);
    }

    div().flex().flex_col().gap_2().child(button).child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .text_xs()
            .text_color(palette.text_muted)
            .child("Tab to move focus · Enter to submit")
            .child("Esc to clear"),
    )
}
