//! Custom `EntityInputHandler` passphrase field backed directly by `Zeroizing<String>`.

use std::fmt;
use std::ops::Range;

use gpui::{
    App, Bounds, CaretPosition, ClipboardItem, Context, CursorStyle, ElementInputHandler,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, KeyBinding, KeyDownEvent,
    MouseButton, MouseDownEvent, PaintQuad, Pixels, Point, Render, ShapedLine, SharedString,
    TextAlign, TextRun, UTF16Selection, Window, actions, canvas, div, point, prelude::*, px, size,
    utf8_to_utf16_offset, utf16_to_utf8_offset,
};
use zeroize::{Zeroize, Zeroizing};

use crate::theme::{self, ThemePalette};

/// GPUI key context for passphrase input controls.
pub(crate) const PASSPHRASE_INPUT_CONTEXT: &str = "MalakaPassphraseInput";

actions!(
    malaka_passphrase_input,
    [
        Backspace,
        Delete,
        MoveLeft,
        MoveRight,
        MoveHome,
        MoveEnd,
        SelectLeft,
        SelectRight,
        SelectAll,
        Paste,
        Copy,
        Cut,
    ]
);

/// Registers editing keybindings for [`PassphraseInput`].
pub(crate) fn bind_passphrase_input_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("delete", Delete, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("left", MoveLeft, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("right", MoveRight, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("home", MoveHome, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("end", MoveEnd, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("shift-left", SelectLeft, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("shift-right", SelectRight, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("secondary-a", SelectAll, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("secondary-v", Paste, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("secondary-c", Copy, Some(PASSPHRASE_INPUT_CONTEXT)),
        KeyBinding::new("secondary-x", Cut, Some(PASSPHRASE_INPUT_CONTEXT)),
    ]);
}

/// Mask visibility state for [`PassphraseInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MaskVisibility {
    /// Display bullets (`•`) instead of passphrase characters.
    #[default]
    Masked,
    /// Reveal plaintext characters temporarily.
    Revealed,
}

impl MaskVisibility {
    const fn toggle(self) -> Self {
        match self {
            Self::Masked => Self::Revealed,
            Self::Revealed => Self::Masked,
        }
    }

    const fn button_label(self) -> &'static str {
        match self {
            Self::Masked => "Show",
            Self::Revealed => "Hide",
        }
    }
}

/// Visual validation state for [`PassphraseInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FieldValidation {
    /// Normal border styling.
    #[default]
    Valid,
    /// Rose error border styling.
    Invalid,
}

/// Non-secret events emitted by [`PassphraseInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassphraseInputEvent {
    /// Emitted whenever the passphrase bytes change.
    Changed,
}

/// Custom single-line passphrase input storing secret text in `Zeroizing<String>`.
///
/// Redacts all secret characters in `Debug` output and disables clipboard copy/cut
/// while masked.
pub(crate) struct PassphraseInput {
    id: SharedString,
    toggle_id: SharedString,
    placeholder: SharedString,
    value: Zeroizing<String>,
    selection: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    mask: MaskVisibility,
    validation: FieldValidation,
    focus_handle: FocusHandle,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
}

impl fmt::Debug for PassphraseInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseInput")
            .field("id", &self.id)
            .field("value", &"[REDACTED]")
            .field("mask", &self.mask)
            .finish_non_exhaustive()
    }
}

impl EventEmitter<PassphraseInputEvent> for PassphraseInput {}

impl Focusable for PassphraseInput {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl PassphraseInput {
    /// Creates an empty, masked [`PassphraseInput`] with a tab-stoppable focus handle.
    pub(crate) fn new(
        id: &'static str,
        placeholder: impl Into<SharedString>,
        tab_index: isize,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle().tab_stop(true).tab_index(tab_index);
        Self {
            id: SharedString::from(id),
            toggle_id: SharedString::from(format!("{id}-toggle")),
            placeholder: placeholder.into(),
            value: Zeroizing::new(String::with_capacity(256)),
            selection: 0..0,
            selection_reversed: false,
            marked_range: None,
            mask: MaskVisibility::Masked,
            validation: FieldValidation::Valid,
            focus_handle,
            last_layout: None,
            last_bounds: None,
        }
    }

    /// Returns a borrowed view of the zeroizing passphrase buffer.
    pub(crate) fn as_str(&self) -> &str {
        self.value.as_str()
    }

    /// Builds a [`malaka_core::Passphrase`] from the current buffer.
    pub(crate) fn to_core_passphrase(&self) -> malaka_core::Passphrase {
        malaka_core::Passphrase::new(self.value.as_str())
    }

    /// Updates error border state without exposing secret data.
    pub(crate) fn set_validation(
        &mut self,
        validation: FieldValidation,
        cx: &mut Context<'_, Self>,
    ) {
        if self.validation != validation {
            self.validation = validation;
            cx.notify();
        }
    }

    /// Zeroizes and clears the passphrase buffer without emitting `Changed` (for programmatic resets).
    pub(crate) fn clear_silent(&mut self, cx: &mut Context<'_, Self>) {
        self.value.zeroize();
        self.value = Zeroizing::new(String::with_capacity(256));
        self.selection = 0..0;
        self.selection_reversed = false;
        self.marked_range = None;
        self.mask = MaskVisibility::Masked;
        self.validation = FieldValidation::Valid;
        self.last_layout = None;
        cx.notify();
    }

    /// Toggles masked (`•`) vs revealed display.
    pub(crate) fn toggle_mask(&mut self, cx: &mut Context<'_, Self>) {
        self.mask = self.mask.toggle();
        self.last_layout = None;
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selection.start
        } else {
            self.selection.end
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<'_, Self>) {
        let clamped = clamp_to_char_boundary(&self.value, offset);
        self.selection = clamped..clamped;
        self.selection_reversed = false;
        cx.notify();
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<'_, Self>) {
        let offset = clamp_to_char_boundary(&self.value, offset);
        if self.selection_reversed {
            self.selection.start = offset;
        } else {
            self.selection.end = offset;
        }
        if self.selection.end < self.selection.start {
            self.selection_reversed = !self.selection_reversed;
            self.selection = self.selection.end..self.selection.start;
        }
        cx.notify();
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.value
            .get(..offset)
            .and_then(|prefix| prefix.char_indices().next_back().map(|(idx, _)| idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        let Some(rest) = self.value.get(offset..) else {
            return self.value.len();
        };
        rest.chars()
            .next()
            .map_or(self.value.len(), |ch| offset + ch.len_utf8())
    }

    fn on_backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.selection.is_empty() {
            let start = self.previous_boundary(self.cursor_offset());
            if start < self.selection.end {
                self.select_to(start, cx);
            } else {
                return;
            }
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.selection.is_empty() {
            let end = self.next_boundary(self.cursor_offset());
            if end > self.selection.start {
                self.select_to(end, cx);
            } else {
                return;
            }
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_move_left(&mut self, _: &MoveLeft, _: &mut Window, cx: &mut Context<'_, Self>) {
        if self.selection.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            self.move_to(prev, cx);
        } else {
            self.move_to(self.selection.start, cx);
        }
    }

    fn on_move_right(&mut self, _: &MoveRight, _: &mut Window, cx: &mut Context<'_, Self>) {
        if self.selection.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            self.move_to(next, cx);
        } else {
            self.move_to(self.selection.end, cx);
        }
    }

    fn on_move_home(&mut self, _: &MoveHome, _: &mut Window, cx: &mut Context<'_, Self>) {
        self.move_to(0, cx);
    }

    fn on_move_end(&mut self, _: &MoveEnd, _: &mut Window, cx: &mut Context<'_, Self>) {
        self.move_to(self.value.len(), cx);
    }

    fn on_select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<'_, Self>) {
        let prev = self.previous_boundary(self.cursor_offset());
        self.select_to(prev, cx);
    }

    fn on_select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<'_, Self>) {
        let next = self.next_boundary(self.cursor_offset());
        self.select_to(next, cx);
    }

    fn on_select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<'_, Self>) {
        self.selection = 0..self.value.len();
        self.selection_reversed = false;
        cx.notify();
    }

    fn on_paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<'_, Self>) {
        if let Some(text) = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .map(Zeroizing::new)
        {
            let single_line = Zeroizing::new(sanitize_single_line(&text));
            self.replace_text_in_range(None, single_line.as_str(), window, cx);
        }
    }

    fn on_copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<'_, Self>) {
        if self.mask == MaskVisibility::Revealed && !self.selection.is_empty() {
            if let Some(slice) = self.value.get(self.selection.clone()) {
                cx.write_to_clipboard(ClipboardItem::new_string(slice.to_owned()));
            }
        }
    }

    fn on_cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.mask == MaskVisibility::Revealed && !self.selection.is_empty() {
            if let Some(slice) = self.value.get(self.selection.clone()) {
                cx.write_to_clipboard(ClipboardItem::new_string(slice.to_owned()));
            }
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        if let (Some(layout), Some(bounds)) = (&self.last_layout, &self.last_bounds) {
            let line_height = window.line_height();
            let rel = point(
                (event.position.x - bounds.origin.x).max(px(0.0)),
                (event.position.y - bounds.origin.y).max(px(0.0)),
            );
            let display_idx = match layout
                .platform_layout
                .caret_from_pixel_point(rel, line_height)
            {
                Ok(caret) | Err(caret) => caret.index,
            };
            let value_idx = self.display_byte_to_value_byte(display_idx);
            self.move_to(value_idx, cx);
        } else {
            cx.notify();
        }
    }

    fn utf8_range_from_utf16(&self, range: Option<Range<usize>>) -> Range<usize> {
        match range {
            Some(range) => {
                let start = utf16_to_utf8_offset(&self.value, range.start);
                let end = utf16_to_utf8_offset(&self.value, range.end);
                start.min(end)..start.max(end)
            }
            None => self
                .marked_range
                .clone()
                .unwrap_or_else(|| self.selection.clone()),
        }
    }

    fn display_offset(&self, value_byte: usize) -> usize {
        let clamped = clamp_to_char_boundary(&self.value, value_byte);
        match self.mask {
            MaskVisibility::Revealed => clamped,
            MaskVisibility::Masked => {
                let target_chars = self
                    .value
                    .get(..clamped)
                    .map_or(0, |prefix| prefix.chars().count());
                target_chars.saturating_mul('•'.len_utf8())
            }
        }
    }

    fn display_text(&self) -> String {
        match self.mask {
            MaskVisibility::Revealed => self.value.as_str().to_owned(),
            MaskVisibility::Masked => "•".repeat(self.value.chars().count()),
        }
    }

    fn display_byte_to_value_byte(&self, display_byte: usize) -> usize {
        match self.mask {
            MaskVisibility::Revealed => clamp_to_char_boundary(&self.value, display_byte),
            MaskVisibility::Masked => {
                let bullet_len = '•'.len_utf8();
                let char_idx = display_byte / bullet_len;
                self.value
                    .char_indices()
                    .nth(char_idx)
                    .map_or(self.value.len(), |(idx, _)| idx)
            }
        }
    }
}

impl EntityInputHandler for PassphraseInput {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<String> {
        if self.mask == MaskVisibility::Masked {
            return None;
        }
        let start = utf16_to_utf8_offset(&self.value, range.start);
        let end = utf16_to_utf8_offset(&self.value, range.end);
        let utf16_start = utf8_to_utf16_offset(&self.value, start);
        let utf16_end = utf8_to_utf16_offset(&self.value, end);
        *adjusted_range = Some(utf16_start..utf16_end);
        self.value.get(start..end).map(str::to_owned)
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<UTF16Selection> {
        let start = utf8_to_utf16_offset(&self.value, self.selection.start);
        let end = utf8_to_utf16_offset(&self.value, self.selection.end);
        Some(UTF16Selection {
            range: start..end,
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<Range<usize>> {
        self.marked_range.as_ref().map(|range| {
            let start = utf8_to_utf16_offset(&self.value, range.start);
            let end = utf8_to_utf16_offset(&self.value, range.end);
            start..end
        })
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<'_, Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let range = self.utf8_range_from_utf16(range);
        let clean = sanitize_single_line(text);
        let new_cursor = range.start + clean.len();
        self.value.replace_range(range, clean.as_str());
        self.selection = new_cursor..new_cursor;
        self.selection_reversed = false;
        self.marked_range = None;
        cx.emit(PassphraseInputEvent::Changed);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let range = self.utf8_range_from_utf16(range);
        let clean = sanitize_single_line(new_text);
        let start = range.start;
        self.value.replace_range(range, clean.as_str());

        if clean.is_empty() {
            self.marked_range = None;
        } else {
            self.marked_range = Some(start..start + clean.len());
        }

        if let Some(sel) = new_selected_range {
            let sel_start = start + utf16_to_utf8_offset(clean.as_str(), sel.start);
            let sel_end = start + utf16_to_utf8_offset(clean.as_str(), sel.end);
            self.selection = sel_start.min(sel_end)..sel_start.max(sel_end);
        } else {
            let end = start + clean.len();
            self.selection = end..end;
        }
        self.selection_reversed = false;
        cx.emit(PassphraseInputEvent::Changed);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(element_bounds)
    }

    fn character_index_for_point(
        &mut self,
        point_px: Point<Pixels>,
        window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<usize> {
        let layout = self.last_layout.as_ref()?;
        let bounds = self.last_bounds.as_ref()?;
        let rel = point(
            (point_px.x - bounds.origin.x).max(px(0.0)),
            (point_px.y - bounds.origin.y).max(px(0.0)),
        );
        let display_idx = match layout
            .platform_layout
            .caret_from_pixel_point(rel, window.line_height())
        {
            Ok(caret) | Err(caret) => caret.index,
        };
        let value_idx = self.display_byte_to_value_byte(display_idx);
        Some(utf8_to_utf16_offset(&self.value, value_idx))
    }
}

impl Render for PassphraseInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let palette = ThemePalette::for_appearance(window.appearance());
        let is_focused = self.focus_handle.is_focused(window);
        let border_color = if self.validation == FieldValidation::Invalid {
            palette.semantic_rose
        } else if is_focused {
            palette.accent_blue
        } else {
            palette.border_hairline
        };

        div()
            .id(self.id.clone())
            .key_context(PASSPHRASE_INPUT_CONTEXT)
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::on_backspace))
            .on_action(cx.listener(Self::on_delete))
            .on_action(cx.listener(Self::on_move_left))
            .on_action(cx.listener(Self::on_move_right))
            .on_action(cx.listener(Self::on_move_home))
            .on_action(cx.listener(Self::on_move_end))
            .on_action(cx.listener(Self::on_select_left))
            .on_action(cx.listener(Self::on_select_right))
            .on_action(cx.listener(Self::on_select_all))
            .on_action(cx.listener(Self::on_paste))
            .on_action(cx.listener(Self::on_copy))
            .on_action(cx.listener(Self::on_cut))
            .on_key_down(cx.listener(|_, event: &KeyDownEvent, _, cx| {
                if matches!(event.keystroke.key.as_str(), "tab" | "enter" | "escape") {
                    cx.propagate();
                }
            }))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .w_full()
            .h(px(42.0))
            .px_3()
            .rounded(theme::RADIUS_MAX)
            .border_1()
            .border_color(border_color)
            .bg(palette.bg_interactive)
            .flex()
            .items_center()
            .gap_2()
            .cursor(CursorStyle::IBeam)
            .child(self.render_text_canvas(window, palette, cx))
            .child(self.render_mask_toggle(palette, cx))
    }
}

impl PassphraseInput {
    fn render_text_canvas(
        &self,
        window: &Window,
        palette: &'static ThemePalette,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        let is_focused = self.focus_handle.is_focused(window);
        let view = cx.entity();
        let view_for_paint = view.clone();
        let focus_handle = self.focus_handle.clone();
        let is_empty = self.value.is_empty();
        let placeholder = self.placeholder.clone();
        let display_text = if is_empty {
            None
        } else {
            Some(self.display_text())
        };
        let cursor_display_byte = self.display_offset(self.cursor_offset());
        let sel_start_display = self.display_offset(self.selection.start);
        let sel_end_display = self.display_offset(self.selection.end);

        div().flex_1().h_full().overflow_hidden().child(
            canvas(
                move |bounds, window, cx| {
                    let font = window.text_style().font();
                    let line_height = window.line_height();
                    let (text_to_shape, text_color) = match display_text.as_deref() {
                        None => (placeholder.clone(), gpui::rgb_to_hsla(palette.text_muted)),
                        Some(text) => (
                            SharedString::from(text.to_owned()),
                            gpui::rgb_to_hsla(palette.text_primary),
                        ),
                    };
                    let run = TextRun {
                        len: text_to_shape.len(),
                        font,
                        color: text_color,
                        background_color: None,
                        underline: None,
                        strikethrough: None,
                        letter_spacing: None,
                    };
                    let shaped = window
                        .text_system()
                        .shape_line(text_to_shape, px(14.0), &[run]);
                    let y_offset = ((bounds.size.height - line_height) / 2.0).max(px(0.0));
                    let origin = point(bounds.origin.x, bounds.origin.y + y_offset);
                    let cursor_x = if is_empty {
                        px(0.0)
                    } else {
                        caret_x_for_byte(&shaped, cursor_display_byte, line_height)
                    };
                    let scroll_x = if cursor_x > bounds.size.width - px(4.0) {
                        cursor_x - (bounds.size.width - px(4.0))
                    } else {
                        px(0.0)
                    };

                    view.update(cx, |input, _| {
                        input.last_layout = Some(shaped.clone());
                        input.last_bounds = Some(bounds);
                    });

                    (shaped, origin, line_height, cursor_x, scroll_x)
                },
                move |bounds, (shaped, origin, line_height, cursor_x, scroll_x), window, cx| {
                    window.handle_input(
                        &focus_handle,
                        ElementInputHandler::new(bounds, view_for_paint.clone()),
                        cx,
                    );
                    let shifted_origin = point(origin.x - scroll_x, origin.y);
                    if !is_empty && sel_start_display != sel_end_display {
                        paint_selection(
                            bounds,
                            shifted_origin,
                            line_height,
                            &shaped,
                            sel_start_display,
                            sel_end_display,
                            palette,
                            window,
                        );
                    }
                    let _ = shaped.paint(
                        shifted_origin,
                        line_height,
                        TextAlign::Left,
                        None,
                        window,
                        cx,
                    );
                    if is_focused {
                        let caret_x = (shifted_origin.x + cursor_x).clamp(
                            bounds.origin.x,
                            bounds.origin.x + bounds.size.width - px(2.0),
                        );
                        let caret_bounds = Bounds::new(
                            point(caret_x, shifted_origin.y + px(2.0)),
                            size(px(1.5), (line_height - px(4.0)).max(px(14.0))),
                        );
                        window.paint_quad(
                            PaintQuad::new(caret_bounds).background(palette.accent_blue),
                        );
                    }
                },
            )
            .size_full(),
        )
    }

    fn render_mask_toggle(
        &self,
        palette: &'static ThemePalette,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        div()
            .id(self.toggle_id.clone())
            .px_2()
            .py_1()
            .rounded(theme::RADIUS_MAX)
            .border_1()
            .border_color(palette.border_hairline)
            .bg(palette.bg_card)
            .text_xs()
            .text_color(palette.text_secondary)
            .cursor_pointer()
            .hover(move |style| {
                style
                    .bg(palette.bg_interactive_hover)
                    .text_color(palette.text_primary)
            })
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _, window, cx| {
                this.toggle_mask(cx);
                window.focus(&this.focus_handle, cx);
            }))
            .child(self.mask.button_label())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "selection painting forwards geometry, byte offsets, palette, and window directly"
)]
fn paint_selection(
    bounds: Bounds<Pixels>,
    shifted_origin: Point<Pixels>,
    line_height: Pixels,
    shaped: &ShapedLine,
    start_display: usize,
    end_display: usize,
    palette: &'static ThemePalette,
    window: &mut Window,
) {
    let start_x = caret_x_for_byte(shaped, start_display, line_height);
    let end_x = caret_x_for_byte(shaped, end_display, line_height);
    let left = (shifted_origin.x + start_x).max(bounds.origin.x);
    let right = (shifted_origin.x + end_x).min(bounds.origin.x + bounds.size.width);
    if right > left {
        window.paint_quad(
            PaintQuad::new(Bounds::new(
                point(left, shifted_origin.y),
                size(right - left, line_height),
            ))
            .background(palette.selection_blue),
        );
    }
}

fn caret_x_for_byte(shaped: &ShapedLine, byte_index: usize, line_height: Pixels) -> Pixels {
    if byte_index > shaped.len() {
        return shaped.width();
    }
    shaped
        .platform_layout
        .caret_bounds(
            CaretPosition::attached_to_next_cluster(byte_index),
            line_height,
        )
        .map_or_else(|| shaped.width(), |bounds| bounds.origin.x)
}

fn sanitize_single_line(text: &str) -> Zeroizing<String> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !matches!(ch, '\n' | '\r' | '\0'))
        .collect();
    Zeroizing::new(cleaned)
}

fn clamp_to_char_boundary(text: &str, idx: usize) -> usize {
    let mut clamped = idx.min(text.len());
    while clamped > 0 && !text.is_char_boundary(clamped) {
        clamped -= 1;
    }
    clamped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_line_sanitizer_strips_newlines_and_nul() {
        let cleaned = sanitize_single_line("alpha\nbeta\rgamma\0delta");
        assert_eq!(cleaned.as_str(), "alphabetagammadelta");
    }

    #[test]
    fn mask_visibility_toggles_cleanly() {
        assert_eq!(MaskVisibility::Masked.button_label(), "Show");
        assert_eq!(MaskVisibility::Masked.toggle(), MaskVisibility::Revealed);
        assert_eq!(MaskVisibility::Revealed.button_label(), "Hide");
    }
}
