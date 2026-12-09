import {
  canSubmitOperation,
  formatBytes,
  getValidationError,
  initialMalakaState,
  keyTypeBadgeLabel,
  malakaReducer,
  MAX_MOBILE_FILE_SIZE_BYTES,
  ORIGINAL_UNTOUCHED_REMINDER,
} from '../useMalakaFlow';
import { DARK_PALETTE, getThemePalette, LIGHT_PALETTE, RADIUS } from '../../theme';
import type { HeaderInspectResult, PickedFile } from '../../../modules/malaka-native';

const samplePlainFile: PickedFile = {
  uri: 'content://com.android.providers.downloads.documents/document/42',
  name: 'report.pdf',
  sizeBytes: 2_400_000,
  mimeType: 'application/pdf',
};

const sampleMlkFile: PickedFile = {
  uri: 'content://com.android.providers.downloads.documents/document/43',
  name: 'report.pdf.mlk',
  sizeBytes: 2_400_256,
  mimeType: 'application/octet-stream',
};

const plainHeader: HeaderInspectResult = {
  isMlk: false,
  formatVersion: null,
  keyType: null,
  payloadKind: null,
  isSupported: true,
  unsupportedReason: null,
};

const validMlkV2Header: HeaderInspectResult = {
  isMlk: true,
  formatVersion: 2,
  keyType: 'Passphrase',
  payloadKind: 'File',
  isSupported: true,
  unsupportedReason: null,
};

const directoryMlkHeader: HeaderInspectResult = {
  isMlk: true,
  formatVersion: 2,
  keyType: 'Passphrase',
  payloadKind: 'DirectoryTar',
  isSupported: false,
  unsupportedReason:
    'This .mlk file contains an encrypted folder, which is currently supported on Malaka Desktop and CLI.',
};

const fido2MlkHeader: HeaderInspectResult = {
  isMlk: true,
  formatVersion: 2,
  keyType: 'Fido2Usb',
  payloadKind: 'File',
  isSupported: false,
  unsupportedReason:
    'This .mlk file is protected with a FIDO2 USB key, which is not yet supported on Malaka Mobile.',
};

describe('malakaReducer state machine', () => {
  test('full encrypt lifecycle Idle -> Ready -> Running -> Completed -> Idle wipes passphrases', () => {
    let state = initialMalakaState;
    expect(state.phase).toBe('Idle');

    state = malakaReducer(state, { type: 'FILE_INSPECT_STARTED', file: samplePlainFile });
    expect(state.phase).toBe('Ready');
    expect(state.isInspecting).toBe(true);
    expect(canSubmitOperation(state)).toBe(false);

    state = malakaReducer(state, {
      type: 'FILE_INSPECTED',
      file: samplePlainFile,
      header: plainHeader,
    });
    expect(state.mode).toBe('Encrypt');
    expect(state.isInspecting).toBe(false);
    expect(canSubmitOperation(state)).toBe(false);

    state = malakaReducer(state, { type: 'SET_PASSPHRASE', value: 'correct-horse-battery-staple' });
    expect(canSubmitOperation(state)).toBe(false);

    state = malakaReducer(state, { type: 'SET_CONFIRM_PASSPHRASE', value: 'mismatch' });
    expect(canSubmitOperation(state)).toBe(false);

    state = malakaReducer(state, {
      type: 'SET_CONFIRM_PASSPHRASE',
      value: 'correct-horse-battery-staple',
    });
    expect(canSubmitOperation(state)).toBe(true);

    state = malakaReducer(state, { type: 'OPERATION_STARTED' });
    expect(state.phase).toBe('Running');
    expect(state.progress?.percent).toBe(0);

    state = malakaReducer(state, {
      type: 'OPERATION_PROGRESS',
      progress: {
        stage: 'Encrypting',
        bytesProcessed: 1_200_000,
        totalBytes: 2_400_000,
        percent: 50,
      },
    });
    expect(state.progress?.percent).toBe(50);

    state = malakaReducer(state, {
      type: 'OPERATION_SUCCEEDED',
      result: {
        outputUri: 'content://media/external/downloads/99',
        displayName: 'report.pdf.mlk',
        savedLocationLabel: 'Downloads/Malaka/report.pdf.mlk',
        sizeBytes: 2_400_256,
      },
    });
    expect(state.phase).toBe('Completed');
    expect(state.passphrase).toBe('');
    expect(state.confirmPassphrase).toBe('');
    expect(state.passphraseStrength).toBeNull();
    expect(state.result?.savedLocationLabel).toBe('Downloads/Malaka/report.pdf.mlk');

    state = malakaReducer(state, { type: 'DISMISS_COMPLETION' });
    expect(state.phase).toBe('Idle');
    expect(state.selectedFile).toBeNull();
    expect(state.result).toBeNull();
  });

  test('auto-switches to Decrypt mode when inspecting a supported .mlk single file', () => {
    let state = malakaReducer(initialMalakaState, {
      type: 'FILE_INSPECTED',
      file: sampleMlkFile,
      header: validMlkV2Header,
    });
    expect(state.mode).toBe('Decrypt');
    expect(canSubmitOperation(state)).toBe(false);

    // Decrypt does not require confirmPassphrase
    state = malakaReducer(state, { type: 'SET_PASSPHRASE', value: 'my-secret' });
    expect(canSubmitOperation(state)).toBe(true);
  });

  test('blocks decrypting .mlk v2 folder archive with Desktop/CLI message', () => {
    let state = malakaReducer(initialMalakaState, {
      type: 'FILE_INSPECTED',
      file: sampleMlkFile,
      header: directoryMlkHeader,
    });
    state = malakaReducer(state, { type: 'SET_PASSPHRASE', value: 'my-secret' });

    expect(state.mode).toBe('Decrypt');
    expect(canSubmitOperation(state)).toBe(false);
    expect(getValidationError(state)).toContain('Desktop and CLI');
  });

  test('blocks unsupported FIDO2 USB key type', () => {
    let state = malakaReducer(initialMalakaState, {
      type: 'FILE_INSPECTED',
      file: sampleMlkFile,
      header: fido2MlkHeader,
    });
    state = malakaReducer(state, { type: 'SET_PASSPHRASE', value: 'my-secret' });

    expect(canSubmitOperation(state)).toBe(false);
    expect(getValidationError(state)).toContain('FIDO2 USB');
  });

  test('blocks files exceeding 1 GiB limit', () => {
    const hugeFile: PickedFile = {
      ...samplePlainFile,
      sizeBytes: MAX_MOBILE_FILE_SIZE_BYTES + 1,
    };
    let state = malakaReducer(initialMalakaState, {
      type: 'FILE_INSPECTED',
      file: hugeFile,
      header: plainHeader,
    });
    state = malakaReducer(state, { type: 'SET_PASSPHRASE', value: 'secret' });
    state = malakaReducer(state, { type: 'SET_CONFIRM_PASSPHRASE', value: 'secret' });

    expect(canSubmitOperation(state)).toBe(false);
    expect(getValidationError(state)).toContain('1 GiB');
  });

  test('cancellation and failure return cleanly to Ready state', () => {
    let state = malakaReducer(initialMalakaState, {
      type: 'FILE_INSPECTED',
      file: sampleMlkFile,
      header: validMlkV2Header,
    });
    state = malakaReducer(state, { type: 'SET_PASSPHRASE', value: 'wrong-passphrase' });
    state = malakaReducer(state, { type: 'OPERATION_STARTED' });
    expect(state.phase).toBe('Running');

    state = malakaReducer(state, { type: 'CANCEL_REQUESTED' });
    expect(state.isCancelling).toBe(true);

    state = malakaReducer(state, { type: 'OPERATION_CANCELLED' });
    expect(state.phase).toBe('Ready');
    expect(state.isCancelling).toBe(false);
    expect(state.errorMessage).toBe('Operation cancelled.');

    state = malakaReducer(state, { type: 'OPERATION_STARTED' });
    state = malakaReducer(state, { type: 'OPERATION_FAILED', message: 'Wrong passphrase' });
    expect(state.phase).toBe('Ready');
    expect(state.errorMessage).toBe('Wrong passphrase');
  });
});

describe('helpers and theme parity', () => {
  test('formatBytes formats sizes cleanly', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(10 * 1024 * 1024)).toBe('10.0 MB');
  });

  test('keyTypeBadgeLabel maps all key types', () => {
    expect(keyTypeBadgeLabel('Passphrase')).toBe('Passphrase');
    expect(keyTypeBadgeLabel('Pin')).toBe('PIN');
    expect(keyTypeBadgeLabel('Fido2Usb')).toBe('FIDO2 USB');
  });

  test('theme tokens match crates/malaka-desktop/src/theme.rs', () => {
    expect(RADIUS).toBe(4);
    expect(getThemePalette('dark')).toEqual(DARK_PALETTE);
    expect(getThemePalette('light')).toEqual(LIGHT_PALETTE);
    expect(DARK_PALETTE.bgCanvas).toBe('#0B0D11');
    expect(DARK_PALETTE.bgCard).toBe('#13161D');
    expect(DARK_PALETTE.accentBlue).toBe('#0090FF');
    expect(LIGHT_PALETTE.bgCanvas).toBe('#F4F5F7');
    expect(LIGHT_PALETTE.bgCard).toBe('#FFFFFF');
    expect(ORIGINAL_UNTOUCHED_REMINDER).toBe('The original file was left untouched.');
  });
});
