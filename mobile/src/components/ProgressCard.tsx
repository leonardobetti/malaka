import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { OperationProgressEvent } from '../../modules/malaka-native';
import { formatBytes, type OperationMode } from '../state/useMalakaFlow';
import { RADIUS, type ThemePalette } from '../theme';

interface ProgressCardProps {
  theme: ThemePalette;
  mode: OperationMode;
  fileName: string;
  progress: OperationProgressEvent | null;
  isCancelling: boolean;
  onCancel: () => void;
}

function formatStage(stage: string, mode: OperationMode): string {
  switch (stage) {
    case 'Staging':
      return 'Preparing file…';
    case 'DERIVING_KEY':
    case 'DerivingKey':
    case 'KeyDerivation':
      return 'Deriving Argon2id key…';
    case 'ENCRYPTING':
    case 'Encrypting':
    case 'Processing':
      return mode === 'Encrypt' ? 'Encrypting chunks…' : 'Decrypting chunks…';
    case 'DECRYPTING':
    case 'Decrypting':
      return 'Decrypting chunks…';
    case 'FINALIZING':
    case 'Finalizing':
    case 'Committing':
      return 'Saving to Downloads/Malaka…';
    default:
      return stage;
  }
}

export function ProgressCard({
  theme,
  mode,
  fileName,
  progress,
  isCancelling,
  onCancel,
}: ProgressCardProps) {
  const percent = Math.max(0, Math.min(100, progress?.percent ?? 0));
  const stageLabel = formatStage(progress?.stage ?? 'Staging', mode);

  return (
    <View
      style={[
        styles.card,
        {
          backgroundColor: theme.bgCard,
          borderColor: theme.borderHairline,
        },
      ]}
    >
      <View style={styles.topRow}>
        <Text style={[styles.stageText, { color: theme.textPrimary }]}>
          {isCancelling ? 'Cancelling…' : stageLabel}
        </Text>
        <Text style={[styles.percentText, { color: theme.accentBlue }]}>{percent}%</Text>
      </View>

      <Text style={[styles.fileName, { color: theme.textSecondary }]} numberOfLines={1}>
        {fileName}
      </Text>

      <View style={[styles.track, { backgroundColor: theme.bgInset, borderColor: theme.borderHairline }]}>
        <View
          style={[
            styles.fill,
            {
              width: `${percent}%`,
              backgroundColor: theme.accentBlue,
            },
          ]}
        />
      </View>

      <View style={styles.footerRow}>
        <Text style={[styles.bytesText, { color: theme.textMuted }]}>
          {progress && progress.totalBytes > 0
            ? `${formatBytes(progress.bytesProcessed)} / ${formatBytes(progress.totalBytes)}`
            : 'Screen stays awake while processing'}
        </Text>
      </View>

      <Pressable
        disabled={isCancelling}
        onPress={onCancel}
        accessibilityRole="button"
        style={({ pressed }) => [
          styles.cancelButton,
          {
            backgroundColor: pressed ? theme.bgInteractiveHover : theme.bgInteractive,
            borderColor: theme.borderStrong,
          },
          isCancelling && styles.disabled,
        ]}
      >
        <Text style={[styles.cancelText, { color: theme.textPrimary }]}>
          {isCancelling ? 'Cancelling…' : 'Cancel'}
        </Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 18,
    gap: 12,
  },
  topRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  stageText: {
    fontSize: 15,
    fontWeight: '600',
  },
  percentText: {
    fontSize: 15,
    fontWeight: '700',
  },
  fileName: {
    fontSize: 13,
  },
  track: {
    height: 8,
    borderRadius: RADIUS,
    borderWidth: 1,
    overflow: 'hidden',
  },
  fill: {
    height: '100%',
  },
  footerRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  bytesText: {
    fontSize: 12,
  },
  cancelButton: {
    marginTop: 4,
    borderRadius: RADIUS,
    borderWidth: 1,
    paddingVertical: 11,
    alignItems: 'center',
  },
  cancelText: {
    fontSize: 14,
    fontWeight: '600',
  },
  disabled: {
    opacity: 0.55,
  },
});
