//! Header mode toggle, drag-and-drop file target, file picker button, and selected file card.

use std::path::Path;

use gpui::{Context, Div, ExternalPaths, FocusHandle, FontWeight, SharedString, div, prelude::*};
use malaka_core::HeaderInfo;

use crate::app::MalakaApp;
use crate::state::{
    FlowPhase, KeyTypeBadge, OperationMode, SelectedFileInfo, SelectedFileKind, TargetKind,
    format_bytes,
};
use crate::theme::{self, ThemePalette};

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
    palette: &'static ThemePalette,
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
        .child(render_brand_lockup(palette))
        .child(
            div()
                .p_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.border_hairline)
                .bg(palette.bg_inset)
                .flex()
                .items_center()
                .gap_1()
                .child(mode_pill(
                    "mode-encrypt",
                    OperationMode::Encrypt,
                    encrypt_sel,
                    locked,
                    palette,
                    cx,
                ))
                .child(mode_pill(
                    "mode-decrypt",
                    OperationMode::Decrypt,
                    decrypt_sel,
                    locked,
                    palette,
                    cx,
                )),
        )
}

fn render_brand_lockup(palette: &'static ThemePalette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child("Malaka"),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_muted)
                .child("Offline encryption · Argon2id + XChaCha20"),
        )
}

fn mode_pill(
    id: &'static str,
    target: OperationMode,
    selection: PillSelection,
    locked: ModeToggleState,
    palette: &'static ThemePalette,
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
            pill.bg(palette.bg_interactive)
                .border_1()
                .border_color(palette.border_strong)
                .text_color(palette.text_primary)
        })
        .when(!is_active, |pill| {
            pill.border_1()
                .border_color(palette.bg_inset)
                .text_color(palette.text_secondary)
        })
        .child(target.label());

    if locked == ModeToggleState::Interactive {
        el = el
            .cursor_pointer()
            .hover(move |style| style.text_color(palette.text_primary))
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
    select_folder_button_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    let mut section = div().flex().flex_col().gap_3();

    match phase {
        FlowPhase::Idle => {
            section = section.child(render_idle_dropzone(
                select_button_focus,
                select_folder_button_focus,
                palette,
                cx,
            ));
        }
        FlowPhase::Ready(file) => {
            section = section.child(render_selected_file_card(file, palette, cx));
        }
        FlowPhase::Processing { file, .. } => {
            section = section.child(render_locked_file_summary(file, palette));
        }
        FlowPhase::CompletedModal { .. } => {}
    }

    if matches!(phase, FlowPhase::Idle) {
        if let Some(err) = inline_error {
            section = section.child(render_error_banner(err, palette));
        }
    }

    section
}

fn render_idle_dropzone(
    select_button_focus: &FocusHandle,
    select_folder_button_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> impl IntoElement {
    div()
        .id("file-dropzone")
        .w_full()
        .px_6()
        .py_8()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_hairline)
        .bg(palette.bg_inset)
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_4()
        .on_drag_over(move |style, _: &ExternalPaths, _, _| {
            style
                .border_color(palette.accent_blue)
                .bg(palette.accent_blue_muted)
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
                .border_color(palette.border_strong)
                .bg(palette.bg_card)
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(palette.text_secondary)
                .child("DROP FILE, FOLDER, OR BROWSE"),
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
                        .text_color(palette.text_primary)
                        .child("Drop any file, folder, or .mlk container here"),
                )
                .child(div().text_xs().text_color(palette.text_muted).child(
                    "Files or folders up to 1 GiB · Smart compression · Original stays untouched",
                )),
        )
        .child(render_picker_buttons(
            select_button_focus,
            select_folder_button_focus,
            palette,
            cx,
        ))
}

fn render_picker_buttons(
    select_button_focus: &FocusHandle,
    select_folder_button_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2p5()
        .child(
            div()
                .id("select-file-btn")
                .track_focus(select_button_focus)
                .focus_visible(move |style| style.border_color(palette.text_primary))
                .px_4()
                .py_2()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.accent_blue)
                .bg(palette.accent_blue)
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(palette.text_on_accent)
                .cursor_pointer()
                .hover(move |style| {
                    style
                        .bg(palette.accent_blue_hover)
                        .border_color(palette.accent_blue_hover)
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_file_picker(window, cx);
                }))
                .child("Select File"),
        )
        .child(
            div()
                .id("select-folder-btn")
                .track_focus(select_folder_button_focus)
                .focus_visible(move |style| style.border_color(palette.accent_blue))
                .px_4()
                .py_2()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.border_strong)
                .bg(palette.bg_interactive)
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(palette.text_primary)
                .cursor_pointer()
                .hover(move |style| style.bg(palette.bg_interactive_hover))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_folder_picker(window, cx);
                }))
                .child("Select Folder"),
        )
}

fn render_selected_file_card(
    file: &SelectedFileInfo,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> impl IntoElement {
    let size_text = format_bytes(file.size_bytes);
    let file_name = SharedString::from(file.file_name.clone());
    let folder_file_count = match file.kind {
        SelectedFileKind::DirectoryForEncrypt { file_count, .. } => Some(file_count),
        _ => None,
    };
    let target_kind = if file.is_directory() {
        TargetKind::Directory
    } else {
        TargetKind::File
    };

    div()
        .id("selected-file-card")
        .w_full()
        .p_4()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_hairline)
        .bg(palette.bg_inset)
        .flex()
        .flex_col()
        .gap_3()
        .on_drag_over(move |style, _: &ExternalPaths, _, _| {
            style
                .border_color(palette.accent_blue)
                .bg(palette.accent_blue_muted)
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
                .child(render_file_identity(
                    file_name,
                    size_text,
                    folder_file_count,
                    palette,
                ))
                .child(render_file_actions(target_kind, palette, cx)),
        )
        .child(render_file_kind_detail(&file.kind, palette))
}

fn render_file_identity(
    file_name: SharedString,
    size_text: String,
    folder_file_count: Option<usize>,
    palette: &'static ThemePalette,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .min_w_0()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .truncate()
                .child(file_name),
        )
        .when_some(folder_file_count, |row, count| {
            row.child(render_folder_badge(count, palette))
        })
        .child(
            div()
                .px_2()
                .py_0p5()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.border_hairline)
                .bg(palette.bg_card)
                .text_xs()
                .text_color(palette.text_secondary)
                .child(size_text),
        )
}

fn render_folder_badge(file_count: usize, palette: &'static ThemePalette) -> Div {
    let label = if file_count == 1 {
        "Folder · 1 file".to_owned()
    } else {
        format!("Folder · {file_count} files")
    };
    div()
        .px_2()
        .py_0p5()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.accent_blue)
        .bg(palette.accent_blue_muted)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(palette.text_primary)
        .child(label)
}

fn render_file_actions(
    target_kind: TargetKind,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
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
                .border_color(palette.border_hairline)
                .bg(palette.bg_interactive)
                .text_xs()
                .text_color(palette.text_secondary)
                .cursor_pointer()
                .hover(move |style| {
                    style
                        .bg(palette.bg_interactive_hover)
                        .text_color(palette.text_primary)
                })
                .on_click(cx.listener(move |this, _, window, cx| match target_kind {
                    TargetKind::Directory => this.open_folder_picker(window, cx),
                    TargetKind::File => this.open_file_picker(window, cx),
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
                .border_color(palette.border_hairline)
                .bg(palette.bg_card)
                .text_xs()
                .text_color(palette.text_muted)
                .cursor_pointer()
                .hover(move |style| {
                    style
                        .bg(palette.bg_interactive_hover)
                        .text_color(palette.text_primary)
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.reset_to_idle(window, cx);
                }))
                .child("Clear"),
        )
}

fn render_locked_file_summary(file: &SelectedFileInfo, palette: &'static ThemePalette) -> Div {
    let folder_file_count = match file.kind {
        SelectedFileKind::DirectoryForEncrypt { file_count, .. } => Some(file_count),
        _ => None,
    };
    div()
        .w_full()
        .p_4()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_hairline)
        .bg(palette.bg_inset)
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .truncate()
                .child(file.file_name.clone()),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .when_some(folder_file_count, |row, count| {
                    row.child(render_folder_badge(count, palette))
                })
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(theme::RADIUS_MAX)
                        .border_1()
                        .border_color(palette.border_hairline)
                        .bg(palette.bg_card)
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(format_bytes(file.size_bytes)),
                ),
        )
}

fn render_file_kind_detail(kind: &SelectedFileKind, palette: &'static ThemePalette) -> Div {
    match kind {
        SelectedFileKind::PlainForEncrypt { predicted_output }
        | SelectedFileKind::DirectoryForEncrypt {
            predicted_output, ..
        } => render_encrypt_output_preview(predicted_output, palette),
        SelectedFileKind::MlkForDecrypt { header, key_type } => {
            render_decrypt_key_badge(header, *key_type, palette)
        }
        SelectedFileKind::InvalidForDecrypt { reason } => render_invalid_mlk_badge(reason, palette),
    }
}

fn render_encrypt_output_preview(predicted_output: &Path, palette: &'static ThemePalette) -> Div {
    let out_name = predicted_output.file_name().map_or_else(
        || predicted_output.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    div()
        .pt_2()
        .border_t_1()
        .border_color(palette.border_hairline)
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .text_xs()
                .text_color(palette.text_muted)
                .child("Predicted output"),
        )
        .child(
            div()
                .px_2p5()
                .py_1()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.accent_blue)
                .bg(palette.accent_blue_muted)
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(palette.text_primary)
                .child(out_name),
        )
}

fn render_decrypt_key_badge(
    header: &HeaderInfo,
    key_type: KeyTypeBadge,
    palette: &'static ThemePalette,
) -> Div {
    let (pill_text, pill_fill, suffix) = match key_type {
        KeyTypeBadge::Passphrase => (
            palette.semantic_emerald,
            palette.semantic_emerald_muted,
            None,
        ),
        KeyTypeBadge::Pin | KeyTypeBadge::Fido2Usb => (
            palette.semantic_amber,
            palette.semantic_amber_muted,
            Some("Release 2"),
        ),
    };
    div()
        .pt_2()
        .border_t_1()
        .border_color(palette.border_hairline)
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
                        .text_color(palette.text_muted)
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
                            .border_color(palette.border_hairline)
                            .bg(palette.bg_card)
                            .text_xs()
                            .text_color(palette.text_secondary)
                            .child(tag),
                    )
                }),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_muted)
                .child(format!(
                    "v{} · {} · {}",
                    header.version, header.kdf_id, header.cipher_id
                )),
        )
}

fn render_invalid_mlk_badge(reason: &str, palette: &'static ThemePalette) -> Div {
    div()
        .pt_2()
        .border_t_1()
        .border_color(palette.border_hairline)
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
                .border_color(palette.semantic_rose)
                .bg(palette.semantic_rose_muted)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.semantic_rose)
                .child("Invalid .mlk"),
        )
        .child(
            div()
                .flex_1()
                .text_xs()
                .text_color(palette.semantic_rose)
                .truncate()
                .child(reason.to_owned()),
        )
}

/// Renders a crisp Rose inline validation/operation error banner.
pub(crate) fn render_error_banner(message: &str, palette: &'static ThemePalette) -> Div {
    div()
        .w_full()
        .px_3p5()
        .py_2p5()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.semantic_rose)
        .bg(palette.semantic_rose_muted)
        .text_xs()
        .text_color(palette.text_primary)
        .child(message.to_owned())
}
