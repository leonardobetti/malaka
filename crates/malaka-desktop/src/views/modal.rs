//! Mandatory completion overlay dialog confirming output path and untouched original file.

use std::path::Path;

use gpui::{Context, Div, FocusHandle, FontWeight, MouseButton, Stateful, div, prelude::*, px};

use crate::app::MalakaApp;
use crate::state::{
    ORIGINAL_FOLDER_UNTOUCHED_REMINDER, ORIGINAL_UNTOUCHED_REMINDER, OperationMode, TargetKind,
};
use crate::theme::{self, ThemePalette};

/// Renders the full-window completion modal requiring explicit **OK** or `Enter` dismissal.
pub(crate) fn render_completion_modal(
    mode: OperationMode,
    output_path: &Path,
    input_kind: TargetKind,
    ok_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Stateful<Div> {
    let output_kind = if output_path.is_dir() {
        TargetKind::Directory
    } else {
        TargetKind::File
    };
    let display_kind = match mode {
        OperationMode::Encrypt => input_kind,
        OperationMode::Decrypt => output_kind,
    };
    div()
        .id("completion-modal-backdrop")
        .absolute()
        .inset_0()
        .bg(palette.modal_backdrop)
        .flex()
        .items_center()
        .justify_center()
        .p_6()
        // Prevent clicks on the backdrop from dismissing or reaching elements underneath.
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
        .child(
            div()
                .id("completion-modal-card")
                .w_full()
                .max_w(px(460.0))
                .p_6()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.border_strong)
                .bg(palette.bg_card)
                .flex()
                .flex_col()
                .gap_4()
                .child(render_modal_header(mode, display_kind, palette))
                .child(render_output_path_box(output_path, output_kind, palette))
                .child(render_untouched_notice(mode, input_kind, palette))
                .child(render_ok_button(ok_focus, palette, cx)),
        )
}

fn render_modal_header(
    mode: OperationMode,
    target_kind: TargetKind,
    palette: &'static ThemePalette,
) -> Div {
    let (badge, headline) = match (mode, target_kind) {
        (OperationMode::Encrypt, TargetKind::Directory) => {
            ("Encrypted", "Folder locked successfully")
        }
        (OperationMode::Encrypt, TargetKind::File) => ("Encrypted", "File locked successfully"),
        (OperationMode::Decrypt, TargetKind::Directory) => {
            ("Decrypted", "Folder unlocked successfully")
        }
        (OperationMode::Decrypt, TargetKind::File) => ("Decrypted", "File unlocked successfully"),
    };
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(
            div()
                .px_2p5()
                .py_0p5()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.semantic_emerald)
                .bg(palette.semantic_emerald_muted)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.semantic_emerald)
                .child(badge),
        )
        .child(
            div()
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child(headline),
        )
}

fn render_output_path_box(
    output_path: &Path,
    output_kind: TargetKind,
    palette: &'static ThemePalette,
) -> Div {
    let label = match output_kind {
        TargetKind::Directory => "Output folder",
        TargetKind::File => "Output file",
    };
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_xs().text_color(palette.text_muted).child(label))
        .child(
            div()
                .p_3()
                .rounded(theme::RADIUS_MAX)
                .border_1()
                .border_color(palette.border_hairline)
                .bg(palette.bg_inset)
                .text_xs()
                .text_color(palette.text_primary)
                .child(output_path.display().to_string()),
        )
}

fn render_untouched_notice(
    mode: OperationMode,
    input_kind: TargetKind,
    palette: &'static ThemePalette,
) -> Div {
    let reminder = match (mode, input_kind) {
        (OperationMode::Encrypt, TargetKind::Directory) => ORIGINAL_FOLDER_UNTOUCHED_REMINDER,
        _ => ORIGINAL_UNTOUCHED_REMINDER,
    };
    div()
        .p_3()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_hairline)
        .bg(palette.bg_inset)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(palette.text_secondary)
        .child(reminder)
}

fn render_ok_button(
    ok_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Stateful<Div> {
    div()
        .id("completion-ok-btn")
        .track_focus(ok_focus)
        .focus_visible(move |style| style.border_color(palette.text_primary))
        .w_full()
        .h(px(40.0))
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.accent_blue)
        .bg(palette.accent_blue)
        .flex()
        .items_center()
        .justify_center()
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(palette.text_on_accent)
        .cursor_pointer()
        .hover(move |style| {
            style
                .bg(palette.accent_blue_hover)
                .border_color(palette.accent_blue_hover)
        })
        .on_click(cx.listener(|this, _, window, cx| {
            this.dismiss_modal(window, cx);
        }))
        .child("OK")
}
