import React from 'react';
import { ActivityIndicator, Pressable, StyleSheet, Text, View } from 'react-native';
import type { HeaderInspectResult, PickedFile } from '../../modules/malaka-native';
import {
  formatBytes,
  keyTypeBadgeLabel,
  type OperationMode,
} from '../state/useMalakaFlow';
import { RADIUS, type ThemePalette } from '../theme';

interface FilePickerCardProps {
  theme: ThemePalette;
  mode: OperationMode;
  selectedFile: PickedFile | null;
  headerInfo: HeaderInspectResult | null;
  isInspecting: boolean;
  disabled: boolean;
  onPickFile: () => void;
  onClearFile: () => void;
}

export function FilePickerCard({
  theme,
  mode,
  selectedFile,
  headerInfo,
  isInspecting,
  disabled,
  onPickFile,
  onClearFile,
}: FilePickerCardProps) {
  if (!selectedFile) {
    return (
      <Pressable
        disabled={disabled}
        onPress={onPickFile}
        accessibilityRole="button"
        accessibilityLabel={mode === 'Decrypt' ? 'Select a .mlk file to unlock' : 'Select a file to lock'}
        style={({ pressed }) => [
          styles.emptyCard,
          {
            backgroundColor: pressed ? theme.bgInteractiveHover : theme.bgCard,
            borderColor: theme.borderStrong,
          },
        ]}
      >
        <View
          style={[
            styles.emptyIconBox,
            { backgroundColor: theme.accentBlueMuted, borderColor: theme.accentBlue },
          ]}
        >
          <Text style={[styles.emptyIconText, { color: theme.accentBlue }]}>
            {mode === 'Decrypt' ? '.mlk' : '+'}
          </Text>
        </View>
        <Text style={[styles.emptyTitle, { color: theme.textPrimary }]}>
          {mode === 'Decrypt' ? 'Select a .mlk file' : 'Select a file to encrypt'}
        </Text>
        <Text style={[styles.emptyHint, { color: theme.textSecondary }]}>
          Single files up to 1 GiB. Saved to Downloads/Malaka without altering the original.
        </Text>
        <View style={[styles.pickButton, { backgroundColor: theme.accentBlue }]}>
          <Text style={[styles.pickButtonText, { color: theme.textOnAccent }]}>
            Choose File
          </Text>
        </View>
      </Pressable>
    );
  }

  const keyType = headerInfo?.keyType ?? null;
  const isPassphraseKey = keyType === 'Passphrase';
  const badgeBg = isPassphraseKey ? theme.semanticEmeraldMuted : theme.semanticAmberMuted;
  const badgeFg = isPassphraseKey ? theme.semanticEmerald : theme.semanticAmber;

  return (
    <View
      style={[
        styles.selectedCard,
        {
          backgroundColor: theme.bgCard,
          borderColor: theme.borderHairline,
        },
      ]}
    >
      <View style={styles.selectedHeader}>
        <Text style={[styles.sectionLabel, { color: theme.textMuted }]}>SELECTED FILE</Text>
        <View style={styles.headerActions}>
          <Pressable disabled={disabled} onPress={onPickFile} hitSlop={8}>
            <Text style={[styles.actionLink, { color: theme.accentBlue }]}>Change</Text>
          </Pressable>
          <Pressable disabled={disabled} onPress={onClearFile} hitSlop={8}>
            <Text style={[styles.actionLink, { color: theme.textMuted }]}>Clear</Text>
          </Pressable>
        </View>
      </View>

      <Text style={[styles.fileName, { color: theme.textPrimary }]} numberOfLines={2}>
        {selectedFile.name}
      </Text>

      <View style={styles.metaRow}>
        <Text style={[styles.metaText, { color: theme.textSecondary }]}>
          {formatBytes(selectedFile.sizeBytes)}
        </Text>

        {isInspecting && (
          <View style={styles.inspectingRow}>
            <ActivityIndicator size="small" color={theme.accentBlue} />
            <Text style={[styles.metaText, { color: theme.textMuted }]}>Inspecting header…</Text>
          </View>
        )}

        {!isInspecting && headerInfo?.isMlk && (
          <View style={styles.badgeRow}>
            {headerInfo.formatVersion !== null && (
              <View
                style={[
                  styles.badge,
                  {
                    backgroundColor: theme.accentBlueMuted,
                    borderColor: theme.accentBlue,
                  },
                ]}
              >
                <Text style={[styles.badgeText, { color: theme.accentBlue }]}>
                  .mlk v{headerInfo.formatVersion}
                </Text>
              </View>
            )}
            {keyType !== null && (
              <View style={[styles.badge, { backgroundColor: badgeBg, borderColor: badgeFg }]}>
                <Text style={[styles.badgeText, { color: badgeFg }]}>
                  {keyTypeBadgeLabel(keyType)}
                </Text>
              </View>
            )}
            {headerInfo.payloadKind === 'DirectoryTar' && (
              <View
                style={[
                  styles.badge,
                  {
                    backgroundColor: theme.semanticAmberMuted,
                    borderColor: theme.semanticAmber,
                  },
                ]}
              >
                <Text style={[styles.badgeText, { color: theme.semanticAmber }]}>
                  Folder Archive
                </Text>
              </View>
            )}
          </View>
        )}
      </View>

      {!isInspecting && headerInfo?.isMlk && !headerInfo.isSupported && headerInfo.unsupportedReason && (
        <View
          style={[
            styles.noticeBox,
            {
              backgroundColor: theme.semanticAmberMuted,
              borderColor: theme.semanticAmber,
            },
          ]}
        >
          <Text style={[styles.noticeText, { color: theme.semanticAmber }]}>
            {headerInfo.unsupportedReason}
          </Text>
        </View>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  emptyCard: {
    borderRadius: RADIUS,
    borderWidth: 1,
    borderStyle: 'dashed',
    padding: 24,
    alignItems: 'center',
    gap: 10,
  },
  emptyIconBox: {
    width: 44,
    height: 44,
    borderRadius: RADIUS,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: 4,
  },
  emptyIconText: {
    fontSize: 16,
    fontWeight: '700',
  },
  emptyTitle: {
    fontSize: 16,
    fontWeight: '600',
  },
  emptyHint: {
    fontSize: 13,
    textAlign: 'center',
    lineHeight: 19,
  },
  pickButton: {
    marginTop: 6,
    paddingHorizontal: 18,
    paddingVertical: 10,
    borderRadius: RADIUS,
  },
  pickButtonText: {
    fontSize: 14,
    fontWeight: '600',
  },
  selectedCard: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 16,
    gap: 10,
  },
  selectedHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  sectionLabel: {
    fontSize: 11,
    fontWeight: '700',
    letterSpacing: 0.6,
  },
  headerActions: {
    flexDirection: 'row',
    gap: 14,
  },
  actionLink: {
    fontSize: 13,
    fontWeight: '600',
  },
  fileName: {
    fontSize: 15,
    fontWeight: '600',
    lineHeight: 20,
  },
  metaRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 8,
  },
  metaText: {
    fontSize: 12,
    fontWeight: '500',
  },
  inspectingRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
  },
  badgeRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 6,
  },
  badge: {
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: RADIUS,
    borderWidth: 1,
  },
  badgeText: {
    fontSize: 11,
    fontWeight: '600',
  },
  noticeBox: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 12,
    marginTop: 2,
  },
  noticeText: {
    fontSize: 13,
    lineHeight: 18,
    fontWeight: '500',
  },
});
