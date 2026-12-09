import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import type { PassphraseStrength } from '../../modules/malaka-native';
import type { OperationMode } from '../state/useMalakaFlow';
import { RADIUS, type ThemePalette } from '../theme';

interface PassphraseFormProps {
  theme: ThemePalette;
  mode: OperationMode;
  passphrase: string;
  confirmPassphrase: string;
  strength: PassphraseStrength | null;
  canSubmit: boolean;
  disabled: boolean;
  errorMessage: string | null;
  onChangePassphrase: (value: string) => void;
  onChangeConfirmPassphrase: (value: string) => void;
  onSubmit: () => void;
}

function getStrengthColor(score: number, theme: ThemePalette): string {
  if (score <= 1) return theme.semanticRose;
  if (score === 2) return theme.semanticAmber;
  return theme.semanticEmerald;
}

export function PassphraseForm({
  theme,
  mode,
  passphrase,
  confirmPassphrase,
  strength,
  canSubmit,
  disabled,
  errorMessage,
  onChangePassphrase,
  onChangeConfirmPassphrase,
  onSubmit,
}: PassphraseFormProps) {
  const [showSecret, setShowSecret] = useState(false);

  const isEncrypt = mode === 'Encrypt';
  const showMismatch =
    isEncrypt &&
    confirmPassphrase.length > 0 &&
    passphrase !== confirmPassphrase;

  const activeSegments = strength ? Math.max(1, Math.min(4, strength.score)) : 0;
  const meterColor = strength ? getStrengthColor(strength.score, theme) : theme.borderHairline;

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
      <View style={styles.labelRow}>
        <Text style={[styles.label, { color: theme.textMuted }]}>PASSPHRASE</Text>
        <Pressable onPress={() => setShowSecret((prev) => !prev)} hitSlop={8}>
          <Text style={[styles.toggleText, { color: theme.accentBlue }]}>
            {showSecret ? 'Hide' : 'Show'}
          </Text>
        </Pressable>
      </View>

      <TextInput
        value={passphrase}
        onChangeText={onChangePassphrase}
        editable={!disabled}
        secureTextEntry={!showSecret}
        autoCorrect={false}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        importantForAutofill="no"
        placeholder={isEncrypt ? 'Enter a strong passphrase' : 'Enter file passphrase'}
        placeholderTextColor={theme.textMuted}
        returnKeyType={isEncrypt ? 'next' : 'done'}
        onSubmitEditing={() => {
          if (!isEncrypt && canSubmit) {
            onSubmit();
          }
        }}
        style={[
          styles.input,
          {
            backgroundColor: theme.bgInset,
            borderColor: theme.borderStrong,
            color: theme.textPrimary,
          },
        ]}
      />

      {isEncrypt && passphrase.length > 0 && (
        <View style={styles.strengthContainer}>
          <View style={styles.meterBar}>
            {[1, 2, 3, 4].map((segment) => {
              const filled = segment <= activeSegments;
              return (
                <View
                  key={segment}
                  style={[
                    styles.meterSegment,
                    {
                      backgroundColor: filled ? meterColor : theme.borderHairline,
                    },
                  ]}
                />
              );
            })}
          </View>
          {strength && (
            <View style={styles.strengthMeta}>
              <Text style={[styles.strengthLabel, { color: meterColor }]}>
                {strength.label}
              </Text>
              <Text style={[styles.crackTime, { color: theme.textMuted }]}>
                Crack time: {strength.crackTimeDisplay}
              </Text>
            </View>
          )}
          {strength?.warning ? (
            <Text style={[styles.hintText, { color: theme.semanticAmber }]}>
              {strength.warning}
            </Text>
          ) : strength?.suggestions?.[0] ? (
            <Text style={[styles.hintText, { color: theme.textSecondary }]}>
              {strength.suggestions[0]}
            </Text>
          ) : null}
        </View>
      )}

      {isEncrypt && (
        <View style={styles.confirmGroup}>
          <Text style={[styles.label, { color: theme.textMuted }]}>CONFIRM PASSPHRASE</Text>
          <TextInput
            value={confirmPassphrase}
            onChangeText={onChangeConfirmPassphrase}
            editable={!disabled}
            secureTextEntry={!showSecret}
            autoCorrect={false}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            importantForAutofill="no"
            placeholder="Re-enter passphrase"
            placeholderTextColor={theme.textMuted}
            returnKeyType="done"
            onSubmitEditing={() => {
              if (canSubmit) {
                onSubmit();
              }
            }}
            style={[
              styles.input,
              {
                backgroundColor: theme.bgInset,
                borderColor: showMismatch ? theme.semanticRose : theme.borderStrong,
                color: theme.textPrimary,
              },
            ]}
          />
          {showMismatch && (
            <Text style={[styles.hintText, { color: theme.semanticRose }]}>
              Passphrases do not match.
            </Text>
          )}
        </View>
      )}

      {errorMessage && (
        <View
          style={[
            styles.errorBox,
            {
              backgroundColor: theme.semanticRoseMuted,
              borderColor: theme.semanticRose,
            },
          ]}
        >
          <Text style={[styles.errorText, { color: theme.semanticRose }]}>
            {errorMessage}
          </Text>
        </View>
      )}

      <Pressable
        disabled={!canSubmit || disabled}
        onPress={onSubmit}
        accessibilityRole="button"
        style={({ pressed }) => [
          styles.submitButton,
          {
            backgroundColor:
              !canSubmit || disabled
                ? theme.bgInteractive
                : pressed
                  ? theme.accentBlueHover
                  : theme.accentBlue,
            borderColor: !canSubmit || disabled ? theme.borderHairline : theme.accentBlue,
          },
        ]}
      >
        <Text
          style={[
            styles.submitText,
            {
              color: !canSubmit || disabled ? theme.textMuted : theme.textOnAccent,
            },
          ]}
        >
          {isEncrypt ? 'Lock File' : 'Unlock File'}
        </Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 16,
    gap: 12,
  },
  labelRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  label: {
    fontSize: 11,
    fontWeight: '700',
    letterSpacing: 0.6,
  },
  toggleText: {
    fontSize: 13,
    fontWeight: '600',
  },
  input: {
    borderRadius: RADIUS,
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 11,
    fontSize: 15,
  },
  strengthContainer: {
    gap: 6,
  },
  meterBar: {
    flexDirection: 'row',
    gap: 5,
  },
  meterSegment: {
    flex: 1,
    height: 4,
    borderRadius: 2,
  },
  strengthMeta: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  strengthLabel: {
    fontSize: 12,
    fontWeight: '600',
  },
  crackTime: {
    fontSize: 12,
  },
  hintText: {
    fontSize: 12,
    lineHeight: 17,
  },
  confirmGroup: {
    gap: 8,
  },
  errorBox: {
    borderRadius: RADIUS,
    borderWidth: 1,
    padding: 12,
  },
  errorText: {
    fontSize: 13,
    lineHeight: 18,
    fontWeight: '500',
  },
  submitButton: {
    borderRadius: RADIUS,
    borderWidth: 1,
    paddingVertical: 13,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 4,
  },
  submitText: {
    fontSize: 15,
    fontWeight: '600',
  },
});
