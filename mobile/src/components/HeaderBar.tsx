import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { OperationMode } from '../state/useMalakaFlow';
import { RADIUS, type ThemePalette } from '../theme';

interface HeaderBarProps {
  theme: ThemePalette;
  mode: OperationMode;
  disabled: boolean;
  onSelectMode: (mode: OperationMode) => void;
}

export function HeaderBar({ theme, mode, disabled, onSelectMode }: HeaderBarProps) {
  return (
    <View style={[styles.container, { borderBottomColor: theme.borderHairline }]}>
      <View style={styles.brandRow}>
        <View
          style={[
            styles.brandMark,
            {
              backgroundColor: theme.bgCard,
              borderColor: theme.borderStrong,
            },
          ]}
        >
          <View style={[styles.lockShackle, { borderColor: theme.textPrimary }]} />
          <View style={[styles.lockBody, { backgroundColor: theme.accentBlue }]} />
        </View>
        <View>
          <Text style={[styles.title, { color: theme.textPrimary }]}>Malaka</Text>
          <Text style={[styles.subtitle, { color: theme.textMuted }]}>
            Offline file encryption
          </Text>
        </View>
      </View>

      <View
        style={[
          styles.segmented,
          {
            backgroundColor: theme.bgInset,
            borderColor: theme.borderHairline,
          },
        ]}
      >
        {(['Encrypt', 'Decrypt'] as const).map((tab) => {
          const active = mode === tab;
          return (
            <Pressable
              key={tab}
              disabled={disabled}
              onPress={() => onSelectMode(tab)}
              accessibilityRole="tab"
              accessibilityState={{ selected: active, disabled }}
              style={[
                styles.segmentButton,
                active && {
                  backgroundColor: theme.accentBlue,
                },
                disabled && styles.disabled,
              ]}
            >
              <Text
                style={[
                  styles.segmentText,
                  { color: active ? theme.textOnAccent : theme.textSecondary },
                ]}
              >
                {tab}
              </Text>
            </Pressable>
          );
        })}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    paddingHorizontal: 20,
    paddingTop: 12,
    paddingBottom: 16,
    borderBottomWidth: 1,
    gap: 14,
  },
  brandRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
  },
  brandMark: {
    width: 34,
    height: 34,
    borderRadius: RADIUS,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  lockShackle: {
    width: 10,
    height: 7,
    borderTopLeftRadius: 5,
    borderTopRightRadius: 5,
    borderWidth: 1.8,
    borderBottomWidth: 0,
    marginBottom: -1,
  },
  lockBody: {
    width: 14,
    height: 10,
    borderRadius: 2,
  },
  title: {
    fontSize: 18,
    fontWeight: '700',
    letterSpacing: -0.3,
  },
  subtitle: {
    fontSize: 12,
    marginTop: 1,
  },
  segmented: {
    flexDirection: 'row',
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 3,
    gap: 4,
  },
  segmentButton: {
    flex: 1,
    paddingVertical: 8,
    borderRadius: RADIUS - 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  segmentText: {
    fontSize: 13,
    fontWeight: '600',
  },
  disabled: {
    opacity: 0.5,
  },
});
