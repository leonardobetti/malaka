//! Dark-first color tokens and layout constants inspired by Linear and `ArtsCraftLauncher`.

use gpui::{Hsla, Pixels, Rgba, hsla, px, rgb, rgba};

/// Main window background canvas (`#0B0D11`).
pub(crate) fn bg_canvas() -> Rgba {
    rgb(0x000B_0D11)
}

/// Elevated primary card surface (`#13161D`).
pub(crate) fn bg_card() -> Rgba {
    rgb(0x0013_161D)
}

/// Subtle inset container surface (`#101319`).
pub(crate) fn bg_inset() -> Rgba {
    rgb(0x0010_1319)
}

/// Interactive input / button surface (`#1A1E28`).
pub(crate) fn bg_interactive() -> Rgba {
    rgb(0x001A_1E28)
}

/// Hovered interactive surface (`#222736`).
pub(crate) fn bg_interactive_hover() -> Rgba {
    rgb(0x0022_2736)
}

/// 1px structural hairline border (`#252A36`).
pub(crate) fn border_hairline() -> Rgba {
    rgb(0x0025_2A36)
}

/// Elevated hairline border (`#313849`).
pub(crate) fn border_strong() -> Rgba {
    rgb(0x0031_3849)
}

/// Maximum border radius across all desktop UI containers and controls (4px).
pub(crate) const RADIUS_MAX: Pixels = px(4.0);

/// Primary accent Radix Blue 9 (`#0090FF`).
pub(crate) fn accent_blue() -> Rgba {
    rgb(0x0000_90FF)
}

/// Hovered primary accent Radix Blue 10 (`#3B9EFF`).
pub(crate) fn accent_blue_hover() -> Rgba {
    rgb(0x003B_9EFF)
}

/// Muted Radix Blue fill (`#0090FF` at ~16% alpha).
pub(crate) fn accent_blue_muted() -> Rgba {
    rgba(0x0090_FF29)
}

/// Radix Blue selection highlight (`#0090FF` at ~28% alpha).
pub(crate) fn selection_blue() -> Hsla {
    hsla(0.573, 1.0, 0.50, 0.28)
}

/// Semantic Emerald (`#10B981`).
pub(crate) fn semantic_emerald() -> Rgba {
    rgb(0x0010_B981)
}

/// Muted Emerald fill.
pub(crate) fn semantic_emerald_muted() -> Rgba {
    rgba(0x10B9_8124)
}

/// Semantic Amber (`#F59E0B`).
pub(crate) fn semantic_amber() -> Rgba {
    rgb(0x00F5_9E0B)
}

/// Muted Amber fill.
pub(crate) fn semantic_amber_muted() -> Rgba {
    rgba(0xF59E_0B24)
}

/// Semantic Rose (`#F43F5E`).
pub(crate) fn semantic_rose() -> Rgba {
    rgb(0x00F4_3F5E)
}

/// Muted Rose fill.
pub(crate) fn semantic_rose_muted() -> Rgba {
    rgba(0xF43F_5E24)
}

/// Modal backdrop overlay (`#05070A` at ~78% alpha).
pub(crate) fn modal_backdrop() -> Rgba {
    rgba(0x0507_0AC8)
}

/// Primary crisp foreground text (`#F3F4F6`).
pub(crate) fn text_primary() -> Rgba {
    rgb(0x00F3_F4F6)
}

/// Secondary label text (`#9CA3AF`).
pub(crate) fn text_secondary() -> Rgba {
    rgb(0x009C_A3AF)
}

/// Muted hint / metadata text (`#6B7280`).
pub(crate) fn text_muted() -> Rgba {
    rgb(0x006B_7280)
}

/// Pure white text for high-contrast accent buttons.
pub(crate) fn text_on_accent() -> Rgba {
    rgb(0x00FF_FFFF)
}

/// Default window width in logical pixels.
pub(crate) const WINDOW_WIDTH: Pixels = px(620.0);

/// Default window height in logical pixels.
pub(crate) const WINDOW_HEIGHT: Pixels = px(720.0);

/// Minimum window width in logical pixels.
pub(crate) const MIN_WINDOW_WIDTH: Pixels = px(540.0);

/// Minimum window height in logical pixels.
pub(crate) const MIN_WINDOW_HEIGHT: Pixels = px(640.0);
