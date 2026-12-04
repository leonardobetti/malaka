//! System-driven dark and light color tokens inspired by Linear and `ArtsCraftLauncher`.

use std::sync::LazyLock;

use gpui::{Hsla, Pixels, Rgba, WindowAppearance, hsla, px, rgb, rgba};

/// Resolved color scheme derived strictly from the operating system appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThemeMode {
    /// System prefers dark mode.
    Dark,
    /// System prefers light mode.
    Light,
}

impl ThemeMode {
    /// Maps a GPUI [`WindowAppearance`] (Linux portal, macOS `NSAppearance`, Windows theme)
    /// into [`ThemeMode`].
    #[must_use]
    pub(crate) const fn from_appearance(appearance: WindowAppearance) -> Self {
        match appearance {
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::Light,
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::Dark,
        }
    }
}

/// Complete semantic color palette for a single [`ThemeMode`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ThemePalette {
    /// Main window background canvas.
    pub(crate) bg_canvas: Rgba,
    /// Elevated primary card surface.
    pub(crate) bg_card: Rgba,
    /// Subtle inset container surface.
    pub(crate) bg_inset: Rgba,
    /// Interactive input / button surface.
    pub(crate) bg_interactive: Rgba,
    /// Hovered interactive surface.
    pub(crate) bg_interactive_hover: Rgba,
    /// 1px structural hairline border.
    pub(crate) border_hairline: Rgba,
    /// Elevated hairline border.
    pub(crate) border_strong: Rgba,
    /// Primary accent Radix Blue 9.
    pub(crate) accent_blue: Rgba,
    /// Hovered primary accent Radix Blue 10.
    pub(crate) accent_blue_hover: Rgba,
    /// Muted Radix Blue fill.
    pub(crate) accent_blue_muted: Rgba,
    /// Radix Blue selection highlight.
    pub(crate) selection_blue: Hsla,
    /// Semantic Emerald foreground/border.
    pub(crate) semantic_emerald: Rgba,
    /// Muted Emerald fill.
    pub(crate) semantic_emerald_muted: Rgba,
    /// Semantic Amber foreground/border.
    pub(crate) semantic_amber: Rgba,
    /// Muted Amber fill.
    pub(crate) semantic_amber_muted: Rgba,
    /// Semantic Rose foreground/border.
    pub(crate) semantic_rose: Rgba,
    /// Muted Rose fill.
    pub(crate) semantic_rose_muted: Rgba,
    /// Modal backdrop overlay.
    pub(crate) modal_backdrop: Rgba,
    /// Primary crisp foreground text.
    pub(crate) text_primary: Rgba,
    /// Secondary label text.
    pub(crate) text_secondary: Rgba,
    /// Muted hint / metadata text.
    pub(crate) text_muted: Rgba,
    /// Pure white text for high-contrast accent buttons.
    pub(crate) text_on_accent: Rgba,
}

static DARK_PALETTE: LazyLock<ThemePalette> = LazyLock::new(ThemePalette::dark);
static LIGHT_PALETTE: LazyLock<ThemePalette> = LazyLock::new(ThemePalette::light);

impl ThemePalette {
    /// Returns the palette matching the given OS [`WindowAppearance`].
    #[must_use]
    pub(crate) fn for_appearance(appearance: WindowAppearance) -> &'static Self {
        Self::for_mode(ThemeMode::from_appearance(appearance))
    }

    /// Returns the palette for an explicit [`ThemeMode`].
    #[must_use]
    pub(crate) fn for_mode(mode: ThemeMode) -> &'static Self {
        match mode {
            ThemeMode::Dark => &DARK_PALETTE,
            ThemeMode::Light => &LIGHT_PALETTE,
        }
    }

    /// Dark palette (`#0B0D11` canvas, `#13161D` card, Radix Blue 9 accent).
    #[must_use]
    pub(crate) fn dark() -> Self {
        Self {
            bg_canvas: rgb(0x000B_0D11),
            bg_card: rgb(0x0013_161D),
            bg_inset: rgb(0x0010_1319),
            bg_interactive: rgb(0x001A_1E28),
            bg_interactive_hover: rgb(0x0022_2736),
            border_hairline: rgb(0x0025_2A36),
            border_strong: rgb(0x0031_3849),
            accent_blue: rgb(0x0000_90FF),
            accent_blue_hover: rgb(0x003B_9EFF),
            accent_blue_muted: rgba(0x0090_FF29),
            selection_blue: hsla(0.573, 1.0, 0.50, 0.28),
            semantic_emerald: rgb(0x0010_B981),
            semantic_emerald_muted: rgba(0x10B9_8124),
            semantic_amber: rgb(0x00F5_9E0B),
            semantic_amber_muted: rgba(0xF59E_0B24),
            semantic_rose: rgb(0x00F4_3F5E),
            semantic_rose_muted: rgba(0xF43F_5E24),
            modal_backdrop: rgba(0x0507_0AC8),
            text_primary: rgb(0x00F3_F4F6),
            text_secondary: rgb(0x009C_A3AF),
            text_muted: rgb(0x006B_7280),
            text_on_accent: rgb(0x00FF_FFFF),
        }
    }

    /// Light palette (`#F4F5F7` canvas, `#FFFFFF` card, Radix Blue 9 accent).
    #[must_use]
    pub(crate) fn light() -> Self {
        Self {
            bg_canvas: rgb(0x00F4_F5F7),
            bg_card: rgb(0x00FF_FFFF),
            bg_inset: rgb(0x00F8_F9FB),
            bg_interactive: rgb(0x00FF_FFFF),
            bg_interactive_hover: rgb(0x00EE_F0F4),
            border_hairline: rgb(0x00E2_E5EC),
            border_strong: rgb(0x00CB_D1DC),
            accent_blue: rgb(0x0000_90FF),
            accent_blue_hover: rgb(0x0005_88F0),
            accent_blue_muted: rgba(0x0090_FF1A),
            selection_blue: hsla(0.573, 1.0, 0.50, 0.22),
            semantic_emerald: rgb(0x0005_9669),
            semantic_emerald_muted: rgba(0x0596_6918),
            semantic_amber: rgb(0x00D9_7706),
            semantic_amber_muted: rgba(0xD977_0618),
            semantic_rose: rgb(0x00E1_1D48),
            semantic_rose_muted: rgba(0xE11D_4816),
            modal_backdrop: rgba(0x0F17_2A66),
            text_primary: rgb(0x0011_1827),
            text_secondary: rgb(0x004B_5563),
            text_muted: rgb(0x006B_7280),
            text_on_accent: rgb(0x00FF_FFFF),
        }
    }
}

/// Maximum border radius across all desktop UI containers and controls (4px).
pub(crate) const RADIUS_MAX: Pixels = px(4.0);

/// Default window width in logical pixels.
pub(crate) const WINDOW_WIDTH: Pixels = px(620.0);

/// Default window height in logical pixels.
pub(crate) const WINDOW_HEIGHT: Pixels = px(720.0);

/// Minimum window width in logical pixels.
pub(crate) const MIN_WINDOW_WIDTH: Pixels = px(540.0);

/// Minimum window height in logical pixels.
pub(crate) const MIN_WINDOW_HEIGHT: Pixels = px(640.0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_window_appearances_to_theme_mode() {
        assert_eq!(
            ThemeMode::from_appearance(WindowAppearance::Light),
            ThemeMode::Light,
            "Light appearance should select ThemeMode::Light"
        );
        assert_eq!(
            ThemeMode::from_appearance(WindowAppearance::VibrantLight),
            ThemeMode::Light,
            "VibrantLight appearance should select ThemeMode::Light"
        );
        assert_eq!(
            ThemeMode::from_appearance(WindowAppearance::Dark),
            ThemeMode::Dark,
            "Dark appearance should select ThemeMode::Dark"
        );
        assert_eq!(
            ThemeMode::from_appearance(WindowAppearance::VibrantDark),
            ThemeMode::Dark,
            "VibrantDark appearance should select ThemeMode::Dark"
        );
    }

    #[test]
    fn light_and_dark_palettes_have_distinct_surfaces_and_text() {
        let dark = ThemePalette::for_appearance(WindowAppearance::Dark);
        let light = ThemePalette::for_appearance(WindowAppearance::Light);

        assert_ne!(
            dark.bg_canvas, light.bg_canvas,
            "dark and light canvas colors must differ"
        );
        assert_ne!(
            dark.bg_card, light.bg_card,
            "dark and light card colors must differ"
        );
        assert_ne!(
            dark.text_primary, light.text_primary,
            "dark and light primary text colors must differ"
        );
        assert_eq!(
            dark.accent_blue, light.accent_blue,
            "Radix Blue primary accent stays consistent across modes"
        );
    }
}
