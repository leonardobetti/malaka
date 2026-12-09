import { useCallback, useEffect, useReducer, useRef } from 'react';
import type {
  HeaderInspectResult,
  KeyType,
  OperationProgressEvent,
  OperationResult,
  PassphraseStrength,
  PickedFile,
} from '../../modules/malaka-native';

export const MAX_MOBILE_FILE_SIZE_BYTES = 1_073_741_824; // 1 GiB
export const ORIGINAL_UNTOUCHED_REMINDER = 'The original file was left untouched.';

export type FlowPhase = 'Idle' | 'Ready' | 'Running' | 'Completed';
export type OperationMode = 'Encrypt' | 'Decrypt';

export interface MalakaFlowState {
  phase: FlowPhase;
  mode: OperationMode;
  selectedFile: PickedFile | null;
  headerInfo: HeaderInspectResult | null;
  passphrase: string;
  confirmPassphrase: string;
  passphraseStrength: PassphraseStrength | null;
  progress: OperationProgressEvent | null;
  result: OperationResult | null;
  errorMessage: string | null;
  isInspecting: boolean;
  isCancelling: boolean;
  safSavedNotice: string | null;
}

export const initialMalakaState: MalakaFlowState = {
  phase: 'Idle',
  mode: 'Encrypt',
  selectedFile: null,
  headerInfo: null,
  passphrase: '',
  confirmPassphrase: '',
  passphraseStrength: null,
  progress: null,
  result: null,
  errorMessage: null,
  isInspecting: false,
  isCancelling: false,
  safSavedNotice: null,
};

export type MalakaAction =
  | { type: 'SET_MODE'; mode: OperationMode }
  | { type: 'FILE_INSPECT_STARTED'; file: PickedFile }
  | { type: 'FILE_INSPECTED'; file: PickedFile; header: HeaderInspectResult }
  | { type: 'FILE_INSPECT_FAILED'; file: PickedFile; message: string }
  | { type: 'CLEAR_FILE' }
  | { type: 'SET_PASSPHRASE'; value: string }
  | { type: 'SET_CONFIRM_PASSPHRASE'; value: string }
  | { type: 'SET_PASSPHRASE_STRENGTH'; strength: PassphraseStrength | null }
  | { type: 'OPERATION_STARTED' }
  | { type: 'OPERATION_PROGRESS'; progress: OperationProgressEvent }
  | { type: 'CANCEL_REQUESTED' }
  | { type: 'OPERATION_SUCCEEDED'; result: OperationResult }
  | { type: 'OPERATION_CANCELLED' }
  | { type: 'OPERATION_FAILED'; message: string }
  | { type: 'SET_SAF_SAVED_NOTICE'; notice: string | null }
  | { type: 'DISMISS_COMPLETION' };

export function keyTypeBadgeLabel(keyType: KeyType): string {
  switch (keyType) {
    case 'Passphrase':
      return 'Passphrase';
    case 'Pin':
      return 'PIN';
    case 'Fido2Usb':
      return 'FIDO2 USB';
  }
}

export function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const decimals = idx === 0 ? 0 : value >= 100 ? 0 : 1;
  return `${value.toFixed(decimals)} ${units[idx]}`;
}

export function getValidationError(state: MalakaFlowState): string | null {
  if (!state.selectedFile) return null;

  if (state.selectedFile.sizeBytes > MAX_MOBILE_FILE_SIZE_BYTES) {
    return 'Files larger than 1 GiB are not supported on Malaka Mobile.';
  }

  if (state.mode === 'Decrypt') {
    if (state.headerInfo && !state.headerInfo.isMlk) {
      return 'The selected file is not a valid .mlk container. Switch to Encrypt mode to lock it.';
    }
    if (state.headerInfo && !state.headerInfo.isSupported && state.headerInfo.unsupportedReason) {
      return state.headerInfo.unsupportedReason;
    }
  }

  return null;
}

export function canSubmitOperation(state: MalakaFlowState): boolean {
  if (state.phase !== 'Ready' || state.isInspecting || !state.selectedFile) {
    return false;
  }
  if (getValidationError(state) !== null) {
    return false;
  }
  if (state.passphrase.length === 0) {
    return false;
  }
  if (state.mode === 'Encrypt') {
    return state.passphrase === state.confirmPassphrase;
  }
  return Boolean(state.headerInfo?.isMlk && state.headerInfo.isSupported);
}

export function malakaReducer(state: MalakaFlowState, action: MalakaAction): MalakaFlowState {
  switch (action.type) {
    case 'SET_MODE': {
      if (state.phase === 'Running' || state.phase === 'Completed') {
        return state;
      }
      return {
        ...state,
        mode: action.mode,
        errorMessage: null,
        confirmPassphrase: action.mode === 'Decrypt' ? '' : state.confirmPassphrase,
      };
    }

    case 'FILE_INSPECT_STARTED': {
      return {
        ...state,
        selectedFile: action.file,
        headerInfo: null,
        isInspecting: true,
        errorMessage: null,
        result: null,
        safSavedNotice: null,
        phase: 'Ready',
      };
    }

    case 'FILE_INSPECTED': {
      const nextMode: OperationMode = action.header.isMlk ? 'Decrypt' : 'Encrypt';
      return {
        ...state,
        phase: 'Ready',
        mode: nextMode,
        selectedFile: action.file,
        headerInfo: action.header,
        isInspecting: false,
        errorMessage: null,
        passphrase: '',
        confirmPassphrase: '',
        passphraseStrength: null,
      };
    }

    case 'FILE_INSPECT_FAILED': {
      return {
        ...state,
        phase: 'Ready',
        selectedFile: action.file,
        headerInfo: null,
        isInspecting: false,
        errorMessage: action.message,
      };
    }

    case 'CLEAR_FILE': {
      if (state.phase === 'Running') return state;
      return {
        ...initialMalakaState,
        mode: state.mode,
      };
    }

    case 'SET_PASSPHRASE': {
      return {
        ...state,
        passphrase: action.value,
        errorMessage: null,
        passphraseStrength: action.value.length === 0 ? null : state.passphraseStrength,
      };
    }

    case 'SET_CONFIRM_PASSPHRASE': {
      return {
        ...state,
        confirmPassphrase: action.value,
        errorMessage: null,
      };
    }

    case 'SET_PASSPHRASE_STRENGTH': {
      return {
        ...state,
        passphraseStrength: action.strength,
      };
    }

    case 'OPERATION_STARTED': {
      if (!canSubmitOperation(state)) return state;
      return {
        ...state,
        phase: 'Running',
        isCancelling: false,
        errorMessage: null,
        progress: {
          stage: 'Staging',
          bytesProcessed: 0,
          totalBytes: state.selectedFile?.sizeBytes ?? 0,
          percent: 0,
        },
      };
    }

    case 'OPERATION_PROGRESS': {
      if (state.phase !== 'Running') return state;
      return {
        ...state,
        progress: action.progress,
      };
    }

    case 'CANCEL_REQUESTED': {
      if (state.phase !== 'Running') return state;
      return {
        ...state,
        isCancelling: true,
      };
    }

    case 'OPERATION_SUCCEEDED': {
      return {
        ...state,
        phase: 'Completed',
        result: action.result,
        progress: null,
        isCancelling: false,
        errorMessage: null,
        // Wipe sensitive passphrase fields from JS state immediately on completion.
        passphrase: '',
        confirmPassphrase: '',
        passphraseStrength: null,
        safSavedNotice: null,
      };
    }

    case 'OPERATION_CANCELLED': {
      return {
        ...state,
        phase: 'Ready',
        progress: null,
        isCancelling: false,
        errorMessage: 'Operation cancelled.',
      };
    }

    case 'OPERATION_FAILED': {
      return {
        ...state,
        phase: 'Ready',
        progress: null,
        isCancelling: false,
        errorMessage: action.message,
      };
    }

    case 'SET_SAF_SAVED_NOTICE': {
      return {
        ...state,
        safSavedNotice: action.notice,
      };
    }

    case 'DISMISS_COMPLETION': {
      return {
        ...initialMalakaState,
        mode: state.mode,
      };
    }
  }
}

export interface MalakaNativeBridge {
  pickFile(): Promise<PickedFile | null>;
  inspectUri(uri: string): Promise<HeaderInspectResult>;
  evaluatePassphrase(passphrase: string): Promise<PassphraseStrength>;
  encryptUri(uri: string, passphrase: string): Promise<OperationResult>;
  decryptUri(uri: string, passphrase: string): Promise<OperationResult>;
  cancelOperation(): Promise<void>;
  shareFile(uri: string, mimeType?: string): Promise<void>;
  saveToSaf(sourceUri: string, filename: string): Promise<string | null>;
  getInitialSharedUri(): Promise<PickedFile | null>;
  addListener(
    eventName: 'onProgress',
    listener: (event: OperationProgressEvent) => void
  ): { remove: () => void };
  addListener(
    eventName: 'onIncomingFile',
    listener: (file: PickedFile) => void
  ): { remove: () => void };
}

export function useMalakaFlow(bridge: MalakaNativeBridge) {
  const [state, dispatch] = useReducer(malakaReducer, initialMalakaState);
  const strengthSeqRef = useRef(0);

  const inspectAndSelectFile = useCallback(
    async (file: PickedFile) => {
      dispatch({ type: 'FILE_INSPECT_STARTED', file });
      try {
        const header = await bridge.inspectUri(file.uri);
        dispatch({ type: 'FILE_INSPECTED', file, header });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Failed to inspect selected file.';
        dispatch({ type: 'FILE_INSPECT_FAILED', file, message });
      }
    },
    [bridge]
  );

  useEffect(() => {
    const progressSub = bridge.addListener('onProgress', (event) => {
      dispatch({ type: 'OPERATION_PROGRESS', progress: event });
    });
    const incomingSub = bridge.addListener('onIncomingFile', (file) => {
      void inspectAndSelectFile(file);
    });

    void bridge.getInitialSharedUri().then((initialFile) => {
      if (initialFile) {
        void inspectAndSelectFile(initialFile);
      }
    });

    return () => {
      progressSub.remove();
      incomingSub.remove();
    };
  }, [bridge, inspectAndSelectFile]);

  const setMode = useCallback((mode: OperationMode) => {
    dispatch({ type: 'SET_MODE', mode });
  }, []);

  const pickFile = useCallback(async () => {
    try {
      const picked = await bridge.pickFile();
      if (picked) {
        await inspectAndSelectFile(picked);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to open file picker.';
      dispatch({ type: 'OPERATION_FAILED', message });
    }
  }, [bridge, inspectAndSelectFile]);

  const clearFile = useCallback(() => {
    dispatch({ type: 'CLEAR_FILE' });
  }, []);

  const setPassphrase = useCallback(
    (value: string) => {
      dispatch({ type: 'SET_PASSPHRASE', value });
      if (value.length === 0) {
        return;
      }
      const seq = ++strengthSeqRef.current;
      void bridge
        .evaluatePassphrase(value)
        .then((strength) => {
          if (strengthSeqRef.current === seq) {
            dispatch({ type: 'SET_PASSPHRASE_STRENGTH', strength });
          }
        })
        .catch(() => {
          // Non-fatal: strength meter is advisory.
        });
    },
    [bridge]
  );

  const setConfirmPassphrase = useCallback((value: string) => {
    dispatch({ type: 'SET_CONFIRM_PASSPHRASE', value });
  }, []);

  const startOperation = useCallback(async () => {
    if (!state.selectedFile || !canSubmitOperation(state)) {
      return;
    }
    const { uri } = state.selectedFile;
    const secret = state.passphrase;
    const isEncrypt = state.mode === 'Encrypt';

    dispatch({ type: 'OPERATION_STARTED' });
    try {
      const result = isEncrypt
        ? await bridge.encryptUri(uri, secret)
        : await bridge.decryptUri(uri, secret);
      dispatch({ type: 'OPERATION_SUCCEEDED', result });
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const message = err instanceof Error ? err.message : 'Operation failed.';
      if (code === 'CANCELLED' || message.toLowerCase().includes('cancel')) {
        dispatch({ type: 'OPERATION_CANCELLED' });
      } else {
        dispatch({ type: 'OPERATION_FAILED', message });
      }
    }
  }, [bridge, state]);

  const cancelOperation = useCallback(async () => {
    dispatch({ type: 'CANCEL_REQUESTED' });
    try {
      await bridge.cancelOperation();
    } catch {
      // Best-effort cancellation.
    }
  }, [bridge]);

  const shareOutput = useCallback(async () => {
    if (!state.result) return;
    await bridge.shareFile(state.result.outputUri);
  }, [bridge, state.result]);

  const saveOutputToFolder = useCallback(async () => {
    if (!state.result) return;
    try {
      const savedUri = await bridge.saveToSaf(state.result.outputUri, state.result.displayName);
      if (savedUri) {
        dispatch({ type: 'SET_SAF_SAVED_NOTICE', notice: 'Copy saved to selected folder.' });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not save copy to folder.';
      dispatch({ type: 'SET_SAF_SAVED_NOTICE', notice: message });
    }
  }, [bridge, state.result]);

  const dismissCompletion = useCallback(() => {
    dispatch({ type: 'DISMISS_COMPLETION' });
  }, []);

  return {
    state,
    canSubmit: canSubmitOperation(state),
    validationError: getValidationError(state),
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
  };
}
