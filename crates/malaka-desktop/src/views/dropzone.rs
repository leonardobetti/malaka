//! Header mode toggle, drag-and-drop file target, file picker button, and selected file card.

use std::path::Path;

use gpui::{Context, Div, ExternalPaths, FocusHandle, FontWeight, SharedString, div, prelude::*};
use malaka_core::HeaderInfo;

use crate::app::MalakaApp;
use crate::state::{
    FlowPhase, KeyTypeBadge, OperationMode, SelectedFileInfo, SelectedFileKind, format_bytes,
};
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModeToggleState {
    Interactive,
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PillSelection {
    Active,
    Inactive,
}

/// Renders the crafted top bar with product identity and Encrypt/Decrypt mode toggle.
pub(crate) fn render_header(
    mode: OperationMode,
    locked: ModeToggleState,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    let encrypt_sel = if mode == OperationMode::Encrypt {
        PillSelection::Active
    } else {
        PillSelection::Inactive
    };
    let decrypt_sel = if mode == OperationMode::Decrypt {
        PillSelection::Active
    } else {
        PillSelection::Inactive
    };

    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .child(render_brand_lockup())
        .child(
            div()
                .p_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::border_hairline())
                .bg(theme::bg_inset())
                .flex()
                .items_center()
                .gap_1()
                .child(mode_pill(
                    "mode-encrypt",
                    OperationMode::Encrypt,
                    encrypt_sel,
                    locked,
                    cx,
                ))
                .child(mode_pill(
                    "mode-decrypt",
                    OperationMode::Decrypt,
                    decrypt_sel,
                    locked,
                    cx,
                )),
        )
}

fn render_brand_lockup() -> Div {
    div()
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text_primary())
                .child("Malaka"),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::text_muted())
                .child("Offline encryption · Argon2id + XChaCha20"),
        )
}

fn mode_pill(
    id: &'static str,
    target: OperationMode,
    selection: PillSelection,
    locked: ModeToggleState,
    cx: &mut Context<'_, MalakaApp>,
) -> impl IntoElement {
    let is_active = selection == PillSelection::Active;
    let mut el = div()
        .id(id)
        .px_3()
        .py_1p5()
        .rounded(theme::RADIUS_MAX)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .flex()
        .items_center()
        .when(is_active, |pill| {
            pill.bg(theme::bg_interactive())
                .border_1()
                .border_color(theme::border_strong())
                .text_color(theme::text_primary())
        })
        .when(!is_active, |pill| {
            pill.border_1()
                .border_color(theme::bg_inset())
                .text_color(theme::text_secondary())
        })
        .child(target.label());

    if locked == ModeToggleState::Interactive {
        el = el
            .cursor_pointer()
            .hover(|style| style.text_color(theme::text_primary()))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.switch_mode(target, window, cx);
            }));
    }

    el
}

/// Renders either the idle drag-and-drop zone or the selected-file inspection card.
pub(crate) fn render_file_section(
    phase: &FlowPhase,
    inline_error: Option<&str>,
    select_button_focus: &FocusHandle,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    let mut section = div().flex().flex_col().gap_3();

    match phase {
        FlowPhase::Idle => {
            section = section.child(render_idle_dropzone(select_button_focus, cx));
        }
        FlowPhase::Ready(file) => {
            section = section.child(render_selected_file_card(file, cx));
        }
        FlowPhase::Processing { file, .. } => {
            section = section.child(render_locked_file_summary(file));
        }
        FlowPhase::CompletedModal { .. } => {}
    }

    if matches!(phase, FlowPhase::Idle) {
        if let Some(err) = inline_error {
            section = section.child(render_error_banner(err));
        }
    }

    section
}

fn render_idle_dropzone(
    select_button_focus: &FocusHandle,
    cx: &mut Context<'_, MalakaApp>,
) -> impl IntoElement {
    div()
        .id("file-dropzone")
        .w_full()
        .px_6()
        .py_8()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(theme::border_hairline())
        .bg(theme::bg_inset())
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_4()
        .on_drag_over(|style, _: &ExternalPaths, _, _| {
            style
                .border_color(theme::accent_blue())
                .bg(theme::accent_blue_muted())
        })
        .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
            if let Some(first) = paths.paths().first() {
                this.handle_file_selected(first.clone(), window, cx);
            }
        }))
        .child(
            div()
                .px_3()
                .py_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::border_strong())
                .bg(theme::bg_card())
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::text_secondary())
                .child("DROP FILE OR BROWSE"),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_primary())
                        .child("Drop any file or .mlk container here"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child("Single file up to 1 GiB · Auto-detects .mlk headers · Original stays untouched"),
                ),
        )
        .child(
            div()
                .id("select-file-btn")
                .track_focus(select_button_focus)
                .focus_visible(|style| style.border_color(theme::text_primary()))
                .px_4()
                .py_2()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::accent_blue())
                .bg(theme::accent_blue())
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::text_on_accent())
                .cursor_pointer()
                .hover(|style| {
                    style
                        .bg(theme::accent_blue_hover())
                        .border_color(theme::accent_blue_hover())
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_file_picker(window, cx);
                }))
                .child("Select File"),
        )
}

fn render_selected_file_card(
    file: &SelectedFileInfo,
    cx: &mut Context<'_, MalakaApp>,
) -> impl IntoElement {
    let size_text = format_bytes(file.size_bytes);
    let file_name = SharedString::from(file.file_name.clone());

    div()
        .id("selected-file-card")
        .w_full()
        .p_4()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(theme::border_hairline())
        .bg(theme::bg_inset())
        .flex()
        .flex_col()
        .gap_3()
        .on_drag_over(|style, _: &ExternalPaths, _, _| {
            style
                .border_color(theme::accent_blue())
                .bg(theme::accent_blue_muted())
        })
        .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
            if let Some(first) = paths.paths().first() {
                this.handle_file_selected(first.clone(), window, cx);
            }
        }))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(render_file_identity(file_name, size_text))
                .child(render_file_actions(cx)),
        )
        .child(render_file_kind_detail(&file.kind))
}

fn render_file_identity(file_name: SharedString, size_text: String) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .min_w_0()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text_primary())
                .truncate()
                .child(file_name),
        )
        .child(
            div()
                .px_2()
                .py_0p5()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::border_hairline())
                .bg(theme::bg_card())
                .text_xs()
                .text_color(theme::text_secondary())
                .child(size_text),
        )
}

fn render_file_actions(cx: &mut Context<'_, MalakaApp>) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(
            div()
                .id("change-file-btn")
                .px_2p5()
                .py_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::border_hairline())
                .bg(theme::bg_interactive())
                .text_xs()
                .text_color(theme::text_secondary())
                .cursor_pointer()
                .hover(|style| {
                    style
                        .bg(theme::bg_interactive_hover())
                        .text_color(theme::text_primary())
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_file_picker(window, cx);
                }))
                .child("Change"),
        )
        .child(
            div()
                .id("clear-file-btn")
                .px_2p5()
                .py_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::border_hairline())
                .bg(theme::bg_card())
                .text_xs()
                .text_color(theme::text_muted())
                .cursor_pointer()
                .hover(|style| {
                    style
                        .bg(theme::bg_interactive())
                        .text_color(theme::text_primary())
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.reset_to_idle(window, cx);
                }))
                .child("Clear"),
        )
}

fn render_locked_file_summary(file: &SelectedFileInfo) -> Div {
    div()
        .w_full()
        .p_4()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(theme::border_hairline())
        .bg(theme::bg_inset())
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text_primary())
                .truncate()
                .child(file.file_name.clone()),
        )
        .child(
            div()
                .px_2()
                .py_0p5()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::border_hairline())
                .bg(theme::bg_card())
                .text_xs()
                .text_color(theme::text_secondary())
                .child(format_bytes(file.size_bytes)),
        )
}

fn render_file_kind_detail(kind: &SelectedFileKind) -> Div {
    match kind {
        SelectedFileKind::PlainForEncrypt { predicted_output } => {
            render_encrypt_output_preview(predicted_output)
        }
        SelectedFileKind::MlkForDecrypt { header, key_type } => {
            render_decrypt_key_badge(header, *key_type)
        }
        SelectedFileKind::InvalidForDecrypt { reason } => render_invalid_mlk_badge(reason),
    }
}

fn render_encrypt_output_preview(predicted_output: &Path) -> Div {
    let out_name = predicted_output.file_name().map_or_else(
        || predicted_output.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    div()
        .pt_2()
        .border_t_1()
        .border_color(theme::border_hairline())
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .text_xs()
                .text_color(theme::text_muted())
                .child("Predicted output"),
        )
        .child(
            div()
                .px_2p5()
                .py_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::accent_blue())
                .bg(theme::accent_blue_muted())
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::text_primary())
                .child(out_name),
        )
}

fn render_decrypt_key_badge(header: &HeaderInfo, key_type: KeyTypeBadge) -> Div {
    let (pill_text, pill_fill, suffix) = match key_type {
        KeyTypeBadge::Passphrase => (
            theme::semantic_emerald(),
            theme::semantic_emerald_muted(),
            None,
        ),
        KeyTypeBadge::Pin | KeyTypeBadge::Fido2Usb => (
            theme::semantic_amber(),
            theme::semantic_amber_muted(),
            Some("Release 2"),
        ),
    };
    div()
        .pt_2()
        .border_t_1()
        .border_color(theme::border_hairline())
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child("Key Type"),
                )
                .child(
                    div()
                        .px_2p5()
                        .py_0p5()
                        .rounded(theme::RADIUS_MAX)
                        .border_1()
                        .border_color(pill_text)
                        .bg(pill_fill)
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pill_text)
                        .child(key_type.label()),
                )
                .when_some(suffix, |row, tag| {
                    row.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded(theme::RADIUS_MAX)
                            .border_1()
                            .border_color(theme::border_hairline())
                            .bg(theme::bg_card())
                            .text_xs()
                            .text_color(theme::text_secondary())
                            .child(tag),
                    )
                }),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::text_muted())
                .child(format!(
                    "v{} · {} · {}",
                    header.version, header.kdf_id, header.cipher_id
                )),
        )
}

fn render_invalid_mlk_badge(reason: &str) -> Div {
    div()
        .pt_2()
        .border_t_1()
        .border_color(theme::border_hairline())
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .px_2p5()
                .py_0p5()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(theme::semantic_rose())
                .bg(theme::semantic_rose_muted())
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::semantic_rose())
                .child("Invalid .mlk"),
        )
        .child(
            div()
                .flex_1()
                .text_xs()
                .text_color(theme::semantic_rose())
                .truncate()
                .child(reason.to_owned()),
        )
}

/// Renders a crisp Rose inline validation/operation error banner.
pub(crate) fn render_error_banner(message: &str) -> Div {
    div()
        .w_full()
        .px_3p5()
        .py_2p5()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(theme::semantic_rose())
        .bg(theme::semantic_rose_muted())
        .text_xs()
        .text_color(theme::text_primary())
        .child(message.to_owned())
}
