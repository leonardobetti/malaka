//! Non-blocking processing progress panel with stage label and Cancel button.

use gpui::{Context, Div, FocusHandle, FontWeight, Stateful, div, prelude::*, px, relative};
use malaka_core::OperationStage;

use crate::app::MalakaApp;
use crate::state::{OperationMode, format_bytes, progress_ratio, stage_label};
use crate::theme::{self, ThemePalette};

/// Cancellation status shown in the progress footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CancelStatus {
    Running,
    Cancelling,
}

/// Renders the live progress card while a background thread encrypts or decrypts.
#[expect(
    clippy::too_many_arguments,
    reason = "progress section renders live worker metrics alongside focus, palette, and context"
)]
pub(crate) fn render_progress_section(
    mode: OperationMode,
    stage: OperationStage,
    bytes_processed: u64,
    total_bytes: u64,
    cancel_status: CancelStatus,
    cancel_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Div {
    let ratio = progress_ratio(bytes_processed, total_bytes, stage);
    let pct_u16 = percentage_u16(bytes_processed, total_bytes, stage);
    let stage_text = match cancel_status {
        CancelStatus::Cancelling => "Cancelling and cleaning up...",
        CancelStatus::Running => stage_label(stage, mode),
    };
    let byte_summary = format!(
        "{} / {}",
        format_bytes(bytes_processed),
        format_bytes(total_bytes)
    );

    div()
        .p_5()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_hairline)
        .bg(palette.bg_inset)
        .flex()
        .flex_col()
        .gap_4()
        .child(render_progress_header(stage_text, pct_u16, palette))
        .child(render_progress_bar(ratio, palette))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child(byte_summary),
                )
                .child(render_cancel_button(
                    cancel_status,
                    cancel_focus,
                    palette,
                    cx,
                )),
        )
}

fn percentage_u16(bytes_processed: u64, total_bytes: u64, stage: OperationStage) -> u16 {
    let fallback = if matches!(stage, OperationStage::Finalizing) {
        100
    } else {
        0
    };
    let raw = bytes_processed
        .saturating_mul(100)
        .checked_div(total_bytes)
        .unwrap_or(fallback)
        .min(100);
    u16::try_from(raw).unwrap_or(100)
}

fn render_progress_header(
    stage_text: &'static str,
    pct_u16: u16,
    palette: &'static ThemePalette,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child(stage_text),
        )
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(palette.accent_blue)
                .child(format!("{pct_u16}%")),
        )
}

fn render_progress_bar(ratio: f32, palette: &'static ThemePalette) -> Div {
    div()
        .w_full()
        .h(px(8.0))
        .rounded(theme::RADIUS_MAX)
        .bg(palette.bg_card)
        .border_1()
        .border_color(palette.border_hairline)
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative(ratio))
                .rounded(px(2.0))
                .bg(palette.accent_blue),
        )
}

fn render_cancel_button(
    cancel_status: CancelStatus,
    cancel_focus: &FocusHandle,
    palette: &'static ThemePalette,
    cx: &mut Context<'_, MalakaApp>,
) -> Stateful<Div> {
    let is_cancelling = cancel_status == CancelStatus::Cancelling;
    let mut btn = div()
        .id("cancel-worker-btn")
        .track_focus(cancel_focus)
        .focus_visible(move |style| style.border_color(palette.text_primary))
        .px_4()
        .py_2()
        .rounded(theme::RADIUS_MAX)
        .border_1()
        .border_color(palette.border_strong)
        .bg(palette.bg_interactive)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(if is_cancelling {
            palette.text_muted
        } else {
            palette.text_primary
        })
        .child(if is_cancelling {
            "Cancelling..."
        } else {
            "Cancel (Esc)"
        });

    if !is_cancelling {
        btn = btn
            .cursor_pointer()
            .hover(move |style| style.bg(palette.bg_interactive_hover))
            .on_click(cx.listener(|this, _, _, cx| {
                this.cancel_processing(cx);
            }));
    }

    btn
}
