import React from 'react';
import { Modal, Pressable, StyleSheet, Text, View } from 'react-native';
import type { OperationResult } from '../../modules/malaka-native';
import {
  formatBytes,
  ORIGINAL_UNTOUCHED_REMINDER,
  type OperationMode,
} from '../state/useMalakaFlow';
import { RADIUS, type ThemePalette } from '../theme';

interface CompletionModalProps {
  visible: boolean;
  theme: ThemePalette;
  mode: OperationMode;
  result: OperationResult | null;
  safSavedNotice: string | null;
  onShare: () => void;
  onSaveToFolder: () => void;
  onConfirmOk: () => void;
}

export function CompletionModal({
  visible,
  theme,
  mode,
  result,
  safSavedNotice,
  onShare,
  onSaveToFolder,
  onConfirmOk,
}: CompletionModalProps) {
  if (!result) return null;

  const isEncrypt = mode === 'Encrypt';

  return (
    <Modal
      visible={visible}
      transparent
      animationType="fade"
      // Mandatory OK dismissal: hardware back button does not silently dismiss.
      onRequestClose={() => {}}
    >
      <View style={[styles.backdrop, { backgroundColor: theme.modalBackdrop }]}>
        <View
          style={[
            styles.dialog,
            {
              backgroundColor: theme.bgCard,
              borderColor: theme.borderStrong,
            },
          ]}
        >
          <View
            style={[
              styles.statusPill,
              {
                backgroundColor: theme.semanticEmeraldMuted,
                borderColor: theme.semanticEmerald,
              },
            ]}
          >
            <Text style={[styles.statusText, { color: theme.semanticEmerald }]}>
              {isEncrypt ? 'Encrypted Successfully' : 'Decrypted Successfully'}
            </Text>
          </View>

          <Text style={[styles.title, { color: theme.textPrimary }]}>
            {isEncrypt ? 'File Locked' : 'File Unlocked'}
          </Text>

          <View
            style={[
              styles.locationBox,
              {
                backgroundColor: theme.bgInset,
                borderColor: theme.borderHairline,
              },
            ]}
          >
            <Text style={[styles.locationLabel, { color: theme.textMuted }]}>SAVED TO</Text>
            <Text style={[styles.locationValue, { color: theme.textPrimary }]}>
              {result.savedLocationLabel}
            </Text>
            <Text style={[styles.sizeText, { color: theme.textSecondary }]}>
              {formatBytes(result.sizeBytes)}
            </Text>
          </View>

          <Text style={[styles.reminder, { color: theme.textSecondary }]}>
            {ORIGINAL_UNTOUCHED_REMINDER}
          </Text>

          {safSavedNotice && (
            <Text style={[styles.safNotice, { color: theme.semanticEmerald }]}>
              {safSavedNotice}
            </Text>
          )}

          <View style={styles.secondaryActions}>
            <Pressable
              onPress={onShare}
              accessibilityRole="button"
              style={({ pressed }) => [
                styles.secondaryButton,
                {
                  backgroundColor: pressed ? theme.bgInteractiveHover : theme.bgInteractive,
                  borderColor: theme.borderStrong,
                },
              ]}
            >
              <Text style={[styles.secondaryText, { color: theme.textPrimary }]}>
                Share / Export
              </Text>
            </Pressable>

            <Pressable
              onPress={onSaveToFolder}
              accessibilityRole="button"
              style={({ pressed }) => [
                styles.secondaryButton,
                {
                  backgroundColor: pressed ? theme.bgInteractiveHover : theme.bgInteractive,
                  borderColor: theme.borderStrong,
                },
              ]}
            >
              <Text style={[styles.secondaryText, { color: theme.textPrimary }]}>
                Save to folder…
              </Text>
            </Pressable>
          </View>

          <Pressable
            onPress={onConfirmOk}
            accessibilityRole="button"
            style={({ pressed }) => [
              styles.okButton,
              {
                backgroundColor: pressed ? theme.accentBlueHover : theme.accentBlue,
              },
            ]}
          >
            <Text style={[styles.okText, { color: theme.textOnAccent }]}>OK</Text>
          </Pressable>
        </View>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  backdrop: {
    flex: 1,
    justifyContent: 'center',
    padding: 20,
  },
  dialog: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 20,
    gap: 14,
  },
  statusPill: {
    alignSelf: 'flex-start',
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: RADIUS,
    borderWidth: 1,
  },
  statusText: {
    fontSize: 12,
    fontWeight: '600',
  },
  title: {
    fontSize: 20,
    fontWeight: '700',
    letterSpacing: -0.3,
  },
  locationBox: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 12,
    gap: 4,
  },
  locationLabel: {
    fontSize: 10,
    fontWeight: '700',
    letterSpacing: 0.6,
  },
  locationValue: {
    fontSize: 13,
    fontWeight: '600',
    lineHeight: 19,
  },
  sizeText: {
    fontSize: 12,
  },
  reminder: {
    fontSize: 13,
    lineHeight: 19,
  },
  safNotice: {
    fontSize: 12,
    fontWeight: '600',
  },
  secondaryActions: {
    flexDirection: 'row',
    gap: 10,
  },
  secondaryButton: {
    flex: 1,
    borderRadius: RADIUS,
    borderWidth: 1,
    paddingVertical: 11,
    alignItems: 'center',
  },
  secondaryText: {
    fontSize: 13,
    fontWeight: '600',
  },
  okButton: {
    borderRadius: RADIUS,
    paddingVertical: 13,
    alignItems: 'center',
  },
  okText: {
    fontSize: 15,
    fontWeight: '600',
  },
});
