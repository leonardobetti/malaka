import { NativeModule, requireNativeModule } from 'expo';

export type KeyType = 'Passphrase' | 'Pin' | 'Fido2Usb';

export type PayloadKind = 'File' | 'DirectoryTar';

export interface PickedFile {
  uri: string;
  name: string;
  sizeBytes: number;
  mimeType: string | null;
}

export interface HeaderInspectResult {
  isMlk: boolean;
  formatVersion: number | null;
  keyType: KeyType | null;
  payloadKind: PayloadKind | null;
  isSupported: boolean;
  unsupportedReason: string | null;
}

export interface PassphraseStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  crackTimeDisplay: string;
  warning: string | null;
  suggestions: string[];
}

export interface OperationProgressEvent {
  stage: string;
  bytesProcessed: number;
  totalBytes: number;
  percent: number;
}

export interface OperationResult {
  outputUri: string;
  displayName: string;
  savedLocationLabel: string;
  sizeBytes: number;
}

export type MalakaNativeEvents = {
  onProgress: (event: OperationProgressEvent) => void;
  onIncomingFile: (file: PickedFile) => void;
};

declare class MalakaNativeModuleType extends NativeModule<MalakaNativeEvents> {
  pickFile(): Promise<PickedFile | null>;
  inspectUri(uri: string): Promise<HeaderInspectResult>;
  evaluatePassphrase(passphrase: string): Promise<PassphraseStrength>;
  encryptUri(uri: string, passphrase: string): Promise<OperationResult>;
  decryptUri(uri: string, passphrase: string): Promise<OperationResult>;
  cancelOperation(): Promise<void>;
  shareFile(uri: string, mimeType?: string): Promise<void>;
  saveToSaf(sourceUri: string, filename: string): Promise<string | null>;
  getInitialSharedUri(): Promise<PickedFile | null>;
}

const MalakaNativeModule = requireNativeModule<MalakaNativeModuleType>('MalakaNative');

export default MalakaNativeModule;
