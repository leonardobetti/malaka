import type { ColorSchemeName } from 'react-native';

export const RADIUS = 4;

export interface ThemePalette {
  mode: 'dark' | 'light';
  bgCanvas: string;
  bgCard: string;
  bgInset: string;
  bgInteractive: string;
  bgInteractiveHover: string;
  borderHairline: string;
  borderStrong: string;
  accentBlue: string;
  accentBlueHover: string;
  accentBlueMuted: string;
  semanticEmerald: string;
  semanticEmeraldMuted: string;
  semanticAmber: string;
  semanticAmberMuted: string;
  semanticRose: string;
  semanticRoseMuted: string;
  modalBackdrop: string;
  textPrimary: string;
  textSecondary: string;
  textMuted: string;
  textOnAccent: string;
}

/** Dark palette matching crates/malaka-desktop/src/theme.rs */
export const DARK_PALETTE: ThemePalette = {
  mode: 'dark',
  bgCanvas: '#0B0D11',
  bgCard: '#13161D',
  bgInset: '#101319',
  bgInteractive: '#1A1E28',
  bgInteractiveHover: '#222736',
  borderHairline: '#252A36',
  borderStrong: '#313849',
  accentBlue: '#0090FF',
  accentBlueHover: '#3B9EFF',
  accentBlueMuted: 'rgba(0, 144, 255, 0.16)',
  semanticEmerald: '#10B981',
  semanticEmeraldMuted: 'rgba(16, 185, 129, 0.14)',
  semanticAmber: '#F59E0B',
  semanticAmberMuted: 'rgba(245, 158, 11, 0.14)',
  semanticRose: '#F43F5E',
  semanticRoseMuted: 'rgba(244, 63, 94, 0.14)',
  modalBackdrop: 'rgba(5, 7, 10, 0.78)',
  textPrimary: '#F3F4F6',
  textSecondary: '#9CA3AF',
  textMuted: '#6B7280',
  textOnAccent: '#FFFFFF',
};

/** Light palette matching crates/malaka-desktop/src/theme.rs */
export const LIGHT_PALETTE: ThemePalette = {
  mode: 'light',
  bgCanvas: '#F4F5F7',
  bgCard: '#FFFFFF',
  bgInset: '#F8F9FB',
  bgInteractive: '#FFFFFF',
  bgInteractiveHover: '#EEF0F4',
  borderHairline: '#E2E5EC',
  borderStrong: '#CBD1DC',
  accentBlue: '#0090FF',
  accentBlueHover: '#0588F0',
  accentBlueMuted: 'rgba(0, 144, 255, 0.10)',
  semanticEmerald: '#059669',
  semanticEmeraldMuted: 'rgba(5, 150, 105, 0.09)',
  semanticAmber: '#D97706',
  semanticAmberMuted: 'rgba(217, 119, 6, 0.09)',
  semanticRose: '#E11D48',
  semanticRoseMuted: 'rgba(225, 29, 72, 0.09)',
  modalBackdrop: 'rgba(15, 23, 42, 0.40)',
  textPrimary: '#111827',
  textSecondary: '#4B5563',
  textMuted: '#6B7280',
  textOnAccent: '#FFFFFF',
};

export function getThemePalette(scheme: ColorSchemeName): ThemePalette {
  return scheme === 'light' ? LIGHT_PALETTE : DARK_PALETTE;
}
