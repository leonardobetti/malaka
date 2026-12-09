import React, { useEffect } from 'react';
import {
  KeyboardAvoidingView,
  Platform,
  ScrollView,
  StyleSheet,
  Text,
  useColorScheme,
  View,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import * as Haptics from 'expo-haptics';
import { activateKeepAwakeAsync, deactivateKeepAwake } from 'expo-keep-awake';
import * as SystemUI from 'expo-system-ui';
import MalakaNativeModule from './modules/malaka-native';
import { HeaderBar } from './src/components/HeaderBar';
import { FilePickerCard } from './src/components/FilePickerCard';
import { PassphraseForm } from './src/components/PassphraseForm';
import { ProgressCard } from './src/components/ProgressCard';
import { CompletionModal } from './src/components/CompletionModal';
import { useMalakaFlow } from './src/state/useMalakaFlow';
import { getThemePalette } from './src/theme';

const KEEP_AWAKE_TAG = 'malaka-crypto-operation';

function MalakaScreen() {
  const colorScheme = useColorScheme();
  const theme = getThemePalette(colorScheme);

  const {
    state,
    canSubmit,
    validationError,
    setMode,
    pickFile,
    clearFile,
    setPassphrase,
    setConfirmPassphrase,
    startOperation,
    cancelOperation,
    shareOutput,
    saveOutputToFolder,
    dismissCompletion,
  } = useMalakaFlow(MalakaNativeModule);

  const isRunning = state.phase === 'Running';

  useEffect(() => {
    void SystemUI.setBackgroundColorAsync(theme.bgCanvas);
  }, [theme.bgCanvas]);

  useEffect(() => {
    if (isRunning) {
      void activateKeepAwakeAsync(KEEP_AWAKE_TAG);
    } else {
      void deactivateKeepAwake(KEEP_AWAKE_TAG);
    }
    return () => {
      void deactivateKeepAwake(KEEP_AWAKE_TAG);
    };
  }, [isRunning]);

  useEffect(() => {
    if (state.phase === 'Completed') {
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
    }
  }, [state.phase]);

  useEffect(() => {
    if (state.errorMessage && state.phase === 'Ready') {
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Error);
    }
  }, [state.errorMessage, state.phase]);

  const activeError = validationError ?? state.errorMessage;

  return (
    <SafeAreaView style={[styles.safeArea, { backgroundColor: theme.bgCanvas }]} edges={['top', 'bottom']}>
      <StatusBar style={theme.mode === 'dark' ? 'light' : 'dark'} />

      <HeaderBar
        theme={theme}
        mode={state.mode}
        disabled={isRunning || state.phase === 'Completed'}
        onSelectMode={setMode}
      />

      <KeyboardAvoidingView
        style={styles.flex}
        behavior={Platform.OS === 'ios' ? 'padding' : undefined}
      >
        <ScrollView
          contentContainerStyle={styles.scrollContent}
          keyboardShouldPersistTaps="handled"
        >
          <FilePickerCard
            theme={theme}
            mode={state.mode}
            selectedFile={state.selectedFile}
            headerInfo={state.headerInfo}
            isInspecting={state.isInspecting}
            disabled={isRunning}
            onPickFile={() => void pickFile()}
            onClearFile={clearFile}
          />

          {state.phase === 'Ready' && state.selectedFile && (
            <PassphraseForm
              theme={theme}
              mode={state.mode}
              passphrase={state.passphrase}
              confirmPassphrase={state.confirmPassphrase}
              strength={state.passphraseStrength}
              canSubmit={canSubmit}
              disabled={state.isInspecting}
              errorMessage={activeError}
              onChangePassphrase={setPassphrase}
              onChangeConfirmPassphrase={setConfirmPassphrase}
              onSubmit={() => void startOperation()}
            />
          )}

          {state.phase === 'Running' && state.selectedFile && (
            <ProgressCard
              theme={theme}
              mode={state.mode}
              fileName={state.selectedFile.name}
              progress={state.progress}
              isCancelling={state.isCancelling}
              onCancel={() => void cancelOperation()}
            />
          )}

          <View style={styles.footer}>
            <Text style={[styles.footerText, { color: theme.textMuted }]}>
              Argon2id + XChaCha20-Poly1305 • 100% offline • Zero telemetry
            </Text>
          </View>
        </ScrollView>
      </KeyboardAvoidingView>

      <CompletionModal
        visible={state.phase === 'Completed'}
        theme={theme}
        mode={state.mode}
        result={state.result}
        safSavedNotice={state.safSavedNotice}
        onShare={() => void shareOutput()}
        onSaveToFolder={() => void saveOutputToFolder()}
        onConfirmOk={dismissCompletion}
      />
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <MalakaScreen />
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
  },
  flex: {
    flex: 1,
  },
  scrollContent: {
    padding: 20,
    gap: 16,
    flexGrow: 1,
  },
  footer: {
    marginTop: 'auto',
    paddingTop: 16,
    alignItems: 'center',
  },
  footerText: {
    fontSize: 11,
    letterSpacing: 0.2,
  },
});
