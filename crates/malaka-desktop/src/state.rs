//! Pure headless UI state machine for Malaka Desktop.
//!
//! Keeps file validation, `.mlk` header inspection, Key Type badge mapping,
//! passphrase strength evaluation, and processing/modal transitions completely
//! independent of GPUI rendering so every transition can be unit-tested cleanly.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use malaka_core::{
    AuthMode, HeaderInfo, MAX_FILE_SIZE, MalakaError, OperationStage, PassphraseStrength,
    ProgressUpdate, evaluate_passphrase, inspect_file, resolve_lock_output_path, scan_directory,
};

/// Mandatory reminder displayed in the completion modal for file operations.
pub const ORIGINAL_UNTOUCHED_REMINDER: &str = "The original file was left untouched in its folder.";

/// Mandatory reminder displayed in the completion modal when encrypting a folder.
pub const ORIGINAL_FOLDER_UNTOUCHED_REMINDER: &str =
    "The original folder was left untouched in its parent directory.";

const FOLDER_DECRYPT_REJECTED_MSG: &str =
    "Folders cannot be decrypted. Switch to Encrypt mode or select a .mlk file.";

/// Whether an input or output target is a single file or a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TargetKind {
    /// Single regular file.
    #[default]
    File,
    /// Directory (folder).
    Directory,
}

/// Active operation mode selected in the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OperationMode {
    /// Encrypt a plain file into a `.mlk` v1 container.
    #[default]
    Encrypt,
    /// Decrypt an existing `.mlk` container back to its original file.
    Decrypt,
}

impl OperationMode {
    /// Human-readable label for the mode toggle.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Encrypt => "Encrypt",
            Self::Decrypt => "Decrypt",
        }
    }

    /// Action verb displayed on the primary submit button.
    pub const fn action_label(self) -> &'static str {
        match self {
            Self::Encrypt => "Lock File",
            Self::Decrypt => "Unlock File",
        }
    }

    /// Confirm-button label shown inside the native OS file or folder picker dialog.
    #[must_use]
    pub const fn picker_prompt(self, target: TargetKind) -> &'static str {
        match (self, target) {
            (Self::Decrypt, TargetKind::File) => "Select .mlk",
            (Self::Encrypt, TargetKind::File) | (_, TargetKind::Directory) => "Select",
        }
    }
}

/// Detected authentication key type badge shown in Decrypt mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyTypeBadge {
    /// Argon2id passphrase (`0x01`), supported in Release 1.
    Passphrase,
    /// PIN-derived key (`0x03`), reserved for Release 2.
    Pin,
    /// FIDO2 hardware USB `hmac-secret` (`0x02`), reserved for Release 2.
    Fido2Usb,
}

impl KeyTypeBadge {
    /// Maps a [`malaka_core::AuthMode`] from an inspected `.mlk` header into a UI badge.
    pub fn from_auth_mode(mode: AuthMode) -> Self {
        match mode {
            AuthMode::Passphrase => Self::Passphrase,
            AuthMode::Pin => Self::Pin,
            #[expect(
                clippy::match_same_arms,
                reason = "explicitly handles AuthMode::Fido2 alongside future non-exhaustive variants"
            )]
            AuthMode::Fido2 => Self::Fido2Usb,
            _ => Self::Fido2Usb,
        }
    }

    /// Display text rendered inside the Key Type pill badge.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Passphrase => "Passphrase",
            Self::Pin => "PIN",
            Self::Fido2Usb => "FIDO2 USB",
        }
    }

    /// Whether Release 1 supports unlocking files protected with this key type.
    pub const fn is_supported_in_v1(self) -> bool {
        matches!(self, Self::Passphrase)
    }

    /// Optional notice explaining Release 2 key types that v1 cannot unlock.
    pub const fn unsupported_notice(self) -> Option<&'static str> {
        match self {
            Self::Passphrase => None,
            Self::Pin => Some(
                "This .mlk file uses a PIN key (Release 2). Malaka v1 can inspect it, \
                 but only Passphrase-protected files can be unlocked in v1.",
            ),
            Self::Fido2Usb => Some(
                "This .mlk file uses a FIDO2 USB hardware key (Release 2). Malaka v1 can \
                 inspect it, but only Passphrase-protected files can be unlocked in v1.",
            ),
        }
    }
}

impl fmt::Display for KeyTypeBadge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Classification of the currently selected input file for the active mode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectedFileKind {
    /// Regular non-`.mlk` file (or `.mlk` when explicitly in Encrypt mode) ready for encryption.
    PlainForEncrypt {
        /// Collision-safe predicted `.mlk` output path.
        predicted_output: PathBuf,
    },
    /// Validated directory ready for streaming archive + encryption into a `.mlk` v2 container.
    DirectoryForEncrypt {
        /// Number of regular files discovered recursively inside the directory.
        file_count: usize,
        /// Collision-safe predicted `.mlk` output path in the parent directory.
        predicted_output: PathBuf,
    },
    /// Validated `.mlk` container with inspected header and detected Key Type badge.
    MlkForDecrypt {
        /// Parsed 56-byte `.mlk` v1 header metadata.
        header: HeaderInfo,
        /// Prominent Key Type badge displayed before passphrase entry.
        key_type: KeyTypeBadge,
    },
    /// User toggled into Decrypt mode while holding a file that failed `.mlk` header inspection.
    InvalidForDecrypt {
        /// Human-readable reason the file cannot be decrypted.
        reason: String,
    },
}

/// Metadata for a validated file or folder selected or dropped into the window.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SelectedFileInfo {
    /// Original input file or folder path.
    pub path: PathBuf,
    /// Display filename or folder name (basename).
    pub file_name: String,
    /// File size or total recursive folder payload size in bytes.
    pub size_bytes: u64,
    /// Mode-specific inspection result.
    pub kind: SelectedFileKind,
}

impl SelectedFileInfo {
    /// Returns `true` when the selected input is a validated directory for encryption.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        matches!(self.kind, SelectedFileKind::DirectoryForEncrypt { .. })
    }
}

/// Snapshot of passphrase strength for the 4-segment meter (contains no secret characters).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StrengthSummary {
    /// `zxcvbn` score in `0..=4`.
    pub score: u8,
    /// Human-readable strength label.
    pub label: &'static str,
    /// Estimated offline slow-hashing crack time display string.
    pub crack_time_display: String,
    /// Optional primary warning from `zxcvbn`.
    pub warning: Option<String>,
    /// Actionable improvement suggestions.
    pub suggestions: Vec<String>,
    /// Whether the passphrase has been entered (empty input renders 0 lit segments).
    pub has_input: bool,
}

impl StrengthSummary {
    /// Builds an empty strength summary before any passphrase characters are typed.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            score: 0,
            label: "Enter a passphrase",
            crack_time_display: String::new(),
            warning: None,
            suggestions: Vec::new(),
            has_input: false,
        }
    }

    /// Evaluates a passphrase using `malaka_core::evaluate_passphrase` without retaining it.
    #[must_use]
    pub fn evaluate(passphrase: &str) -> Self {
        if passphrase.is_empty() {
            return Self::empty();
        }
        let PassphraseStrength {
            score,
            label,
            crack_time_display,
            warning,
            suggestions,
            ..
        } = evaluate_passphrase(passphrase);
        Self {
            score,
            label,
            crack_time_display,
            warning,
            suggestions,
            has_input: true,
        }
    }

    /// Number of lit meter segments in `0..=4`.
    #[must_use]
    pub const fn lit_segments(&self) -> u8 {
        if !self.has_input {
            0
        } else if self.score == 0 {
            1
        } else if self.score > 4 {
            4
        } else {
            self.score
        }
    }

    /// Returns `true` when the typed passphrase is weak (`score <= 1`) and merits an amber warning.
    #[must_use]
    pub const fn is_weak_warning(&self) -> bool {
        self.has_input && self.score <= 1
    }
}

impl Default for StrengthSummary {
    fn default() -> Self {
        Self::empty()
    }
}

/// Active phase of the desktop workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlowPhase {
    /// No valid file selected yet; waiting for picker or drag-and-drop.
    Idle,
    /// Valid single file selected and inspected; ready for passphrase entry.
    Ready(SelectedFileInfo),
    /// Background thread is executing `encrypt_file_with_progress` or `decrypt_file_with_progress`.
    Processing {
        /// File currently being processed.
        file: SelectedFileInfo,
        /// Current operation stage from `malaka-core`.
        stage: OperationStage,
        /// Payload bytes processed so far.
        bytes_processed: u64,
        /// Total input bytes.
        total_bytes: u64,
        /// Whether Cancel has been requested while the worker winds down.
        cancelling: bool,
    },
    /// Mandatory completion modal requiring explicit OK acknowledgement.
    CompletedModal {
        /// Operation mode that finished.
        mode: OperationMode,
        /// Exact path of the generated output file.
        output_path: PathBuf,
    },
}

/// Pure UI state machine for `malaka-desktop`.
///
/// Never stores plaintext passphrases; those stay inside `PassphraseInput` (`Zeroizing<String>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppState {
    /// Current operation mode (Encrypt / Decrypt).
    pub mode: OperationMode,
    /// Current workflow phase.
    pub phase: FlowPhase,
    /// Inline error banner shown in `Idle` or `Ready` phase.
    pub inline_error: Option<String>,
    /// Live `zxcvbn` strength evaluation for Encrypt mode.
    pub strength: StrengthSummary,
    /// Whether primary and confirm passphrases currently match in Encrypt mode.
    pub passphrases_match: bool,
    /// Whether primary passphrase currently has at least one byte.
    pub has_passphrase: bool,
    /// Whether confirm passphrase currently has at least one byte.
    pub has_confirm_passphrase: bool,
    /// Whether the most recently started operation targeted a file or directory.
    last_input_kind: TargetKind,
}

impl AppState {
    /// Creates a fresh idle desktop state in Encrypt mode.
    #[must_use]
    pub fn new() -> Self {
        Self {
            mode: OperationMode::Encrypt,
            phase: FlowPhase::Idle,
            inline_error: None,
            strength: StrengthSummary::empty(),
            passphrases_match: true,
            has_passphrase: false,
            has_confirm_passphrase: false,
            last_input_kind: TargetKind::File,
        }
    }

    /// Returns whether the most recently started operation targeted a file or directory.
    #[must_use]
    pub const fn last_input_kind(&self) -> TargetKind {
        self.last_input_kind
    }

    /// Returns `true` when the most recently started operation targeted a directory.
    #[must_use]
    pub const fn last_input_is_directory(&self) -> bool {
        matches!(self.last_input_kind, TargetKind::Directory)
    }

    /// Action verb displayed on the primary submit button for the current mode and selection.
    #[must_use]
    pub const fn action_label(&self) -> &'static str {
        match (&self.mode, &self.phase) {
            (OperationMode::Encrypt, FlowPhase::Ready(file)) if file.is_directory() => {
                "Lock Folder"
            }
            _ => self.mode.action_label(),
        }
    }

    /// Switches between Encrypt and Decrypt modes when not actively processing or in the modal.
    pub fn set_mode(&mut self, mode: OperationMode) {
        if matches!(
            self.phase,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
        ) {
            return;
        }
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        self.inline_error = None;

        if let FlowPhase::Ready(file) = &self.phase {
            let path = file.path.clone();
            let prev_size = file.size_bytes;
            self.apply_mode_to_selected_file(&path, prev_size);
        }
    }

    /// Validates a selected or dropped path, auto-detects `.mlk` magic via [`inspect_file`],
    /// and transitions to [`FlowPhase::Ready`] or sets an inline validation error.
    pub fn select_file(&mut self, path: impl AsRef<Path>) {
        if matches!(
            self.phase,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
        ) {
            return;
        }

        let path = path.as_ref();

        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) => {
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(format!("Could not read selected file: {err}"));
                return;
            }
        };

        if meta.is_dir() {
            if self.mode == OperationMode::Decrypt {
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(FOLDER_DECRYPT_REJECTED_MSG.to_owned());
                return;
            }
            self.select_directory_for_encrypt(path);
            return;
        }
        if !meta.is_file() {
            self.phase = FlowPhase::Idle;
            self.inline_error = Some(MalakaError::NotARegularFile.to_string());
            return;
        }

        self.select_regular_file(path, meta.len());
    }

    fn select_regular_file(&mut self, path: &Path, size_bytes: u64) {
        let file_name = display_file_name(path);

        match inspect_file(path) {
            Ok(header) => {
                let key_type = KeyTypeBadge::from_auth_mode(header.auth_mode);
                self.mode = OperationMode::Decrypt;
                self.inline_error = None;
                self.phase = FlowPhase::Ready(SelectedFileInfo {
                    path: path.to_path_buf(),
                    file_name,
                    size_bytes,
                    kind: SelectedFileKind::MlkForDecrypt { header, key_type },
                });
            }
            Err(MalakaError::InvalidMagic | MalakaError::TruncatedHeader { actual: 0..=3, .. }) => {
                if has_mlk_extension(path) {
                    self.mode = OperationMode::Decrypt;
                    self.inline_error = None;
                    self.phase = FlowPhase::Ready(SelectedFileInfo {
                        path: path.to_path_buf(),
                        file_name,
                        size_bytes,
                        kind: SelectedFileKind::InvalidForDecrypt {
                            reason: "Not a valid .mlk container (missing MLK header)".to_owned(),
                        },
                    });
                } else if size_bytes > MAX_FILE_SIZE {
                    self.mode = OperationMode::Encrypt;
                    self.phase = FlowPhase::Idle;
                    self.inline_error = Some(
                        MalakaError::FileTooLarge {
                            size: size_bytes,
                            max: MAX_FILE_SIZE,
                        }
                        .to_string(),
                    );
                } else {
                    match resolve_lock_output_path(path) {
                        Ok(predicted_output) => {
                            self.mode = OperationMode::Encrypt;
                            self.inline_error = None;
                            self.phase = FlowPhase::Ready(SelectedFileInfo {
                                path: path.to_path_buf(),
                                file_name,
                                size_bytes,
                                kind: SelectedFileKind::PlainForEncrypt { predicted_output },
                            });
                        }
                        Err(err) => {
                            self.mode = OperationMode::Encrypt;
                            self.phase = FlowPhase::Idle;
                            self.inline_error = Some(err.to_string());
                        }
                    }
                }
            }
            Err(MalakaError::Io(err)) => {
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(format!("Could not read selected file: {err}"));
            }
            Err(err) => {
                // Header started with `MLK\0` (or failed inspection with version/auth/truncation error).
                self.mode = OperationMode::Decrypt;
                self.inline_error = None;
                self.phase = FlowPhase::Ready(SelectedFileInfo {
                    path: path.to_path_buf(),
                    file_name,
                    size_bytes,
                    kind: SelectedFileKind::InvalidForDecrypt {
                        reason: err.to_string(),
                    },
                });
            }
        }
    }

    fn select_directory_for_encrypt(&mut self, path: &Path) {
        let scan = match scan_directory(path) {
            Ok(scan) => scan,
            Err(err) => {
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(err.to_string());
                return;
            }
        };

        match resolve_lock_output_path(path) {
            Ok(predicted_output) => {
                self.mode = OperationMode::Encrypt;
                self.inline_error = None;
                self.phase = FlowPhase::Ready(SelectedFileInfo {
                    path: path.to_path_buf(),
                    file_name: scan.dir_name,
                    size_bytes: scan.total_bytes,
                    kind: SelectedFileKind::DirectoryForEncrypt {
                        file_count: scan.file_count,
                        predicted_output,
                    },
                });
            }
            Err(err) => {
                self.mode = OperationMode::Encrypt;
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(err.to_string());
            }
        }
    }

    fn apply_mode_to_selected_file(&mut self, path: &Path, prev_size: u64) {
        let meta = match fs::metadata(path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(meta) if meta.is_dir() => {
                match self.mode {
                    OperationMode::Encrypt => self.select_directory_for_encrypt(path),
                    OperationMode::Decrypt => {
                        self.phase = FlowPhase::Ready(SelectedFileInfo {
                            path: path.to_path_buf(),
                            file_name: display_file_name(path),
                            size_bytes: prev_size,
                            kind: SelectedFileKind::InvalidForDecrypt {
                                reason: FOLDER_DECRYPT_REJECTED_MSG.to_owned(),
                            },
                        });
                    }
                }
                return;
            }
            Ok(_) => {
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(MalakaError::NotARegularFile.to_string());
                return;
            }
            Err(err) => {
                self.phase = FlowPhase::Idle;
                self.inline_error = Some(format!("Could not read selected file: {err}"));
                return;
            }
        };

        let size_bytes = meta.len();
        let file_name = display_file_name(path);

        match self.mode {
            OperationMode::Encrypt => {
                if size_bytes > MAX_FILE_SIZE {
                    self.phase = FlowPhase::Idle;
                    self.inline_error = Some(
                        MalakaError::FileTooLarge {
                            size: size_bytes,
                            max: MAX_FILE_SIZE,
                        }
                        .to_string(),
                    );
                    return;
                }
                match resolve_lock_output_path(path) {
                    Ok(predicted_output) => {
                        self.phase = FlowPhase::Ready(SelectedFileInfo {
                            path: path.to_path_buf(),
                            file_name,
                            size_bytes,
                            kind: SelectedFileKind::PlainForEncrypt { predicted_output },
                        });
                    }
                    Err(err) => {
                        self.phase = FlowPhase::Idle;
                        self.inline_error = Some(err.to_string());
                    }
                }
            }
            OperationMode::Decrypt => {
                let kind = match inspect_file(path) {
                    Ok(header) => SelectedFileKind::MlkForDecrypt {
                        key_type: KeyTypeBadge::from_auth_mode(header.auth_mode),
                        header,
                    },
                    Err(err) => SelectedFileKind::InvalidForDecrypt {
                        reason: err.to_string(),
                    },
                };
                self.phase = FlowPhase::Ready(SelectedFileInfo {
                    path: path.to_path_buf(),
                    file_name,
                    size_bytes,
                    kind,
                });
            }
        }
    }

    /// Updates live strength meter and passphrase confirmation matching without storing secrets.
    pub fn sync_passphrase_feedback(&mut self, passphrase: &str, confirm: &str) {
        self.has_passphrase = !passphrase.is_empty();
        self.has_confirm_passphrase = !confirm.is_empty();
        self.passphrases_match = passphrase == confirm;
        self.strength = StrengthSummary::evaluate(passphrase);
    }

    /// Clears any transient inline error (for example when the user edits passphrase text).
    pub fn clear_inline_error(&mut self) {
        self.inline_error = None;
    }

    /// Clears the selected file and resets back to [`FlowPhase::Idle`].
    pub fn reset_to_idle(&mut self) {
        if matches!(self.phase, FlowPhase::Processing { .. }) {
            return;
        }
        self.phase = FlowPhase::Idle;
        self.inline_error = None;
        self.strength = StrengthSummary::empty();
        self.passphrases_match = true;
        self.has_passphrase = false;
        self.has_confirm_passphrase = false;
        self.last_input_kind = TargetKind::File;
    }

    /// Dismisses the mandatory completion modal (`OK` / `Enter`) and returns to [`FlowPhase::Idle`].
    pub fn dismiss_completion_modal(&mut self) {
        if matches!(self.phase, FlowPhase::CompletedModal { .. }) {
            self.reset_to_idle();
        }
    }

    /// Returns `true` when the primary Lock / Unlock submit button should be enabled.
    #[must_use]
    pub fn can_submit(&self) -> bool {
        let FlowPhase::Ready(file) = &self.phase else {
            return false;
        };
        if !self.has_passphrase {
            return false;
        }
        match (self.mode, &file.kind) {
            (
                OperationMode::Encrypt,
                SelectedFileKind::PlainForEncrypt { .. }
                | SelectedFileKind::DirectoryForEncrypt { .. },
            ) => self.has_confirm_passphrase && self.passphrases_match,
            (OperationMode::Decrypt, SelectedFileKind::MlkForDecrypt { key_type, .. }) => {
                key_type.is_supported_in_v1()
            }
            _ => false,
        }
    }

    /// Validates current inputs and transitions into [`FlowPhase::Processing`] if ready.
    ///
    /// Returns the input [`PathBuf`] and [`OperationMode`] for the background worker on success,
    /// or sets `inline_error` and returns `None` when blocked by validation.
    pub fn try_begin_processing(
        &mut self,
        passphrase: &str,
        confirm: &str,
    ) -> Option<(OperationMode, PathBuf)> {
        self.sync_passphrase_feedback(passphrase, confirm);

        let FlowPhase::Ready(file) = &self.phase else {
            self.inline_error = Some("Select a file first.".to_owned());
            return None;
        };

        match self.mode {
            OperationMode::Encrypt => {
                if !matches!(
                    file.kind,
                    SelectedFileKind::PlainForEncrypt { .. }
                        | SelectedFileKind::DirectoryForEncrypt { .. }
                ) {
                    self.inline_error =
                        Some("Selected item is not ready for encryption.".to_owned());
                    return None;
                }
                if passphrase.is_empty() {
                    let target = if file.is_directory() {
                        "folder"
                    } else {
                        "file"
                    };
                    self.inline_error =
                        Some(format!("Enter a passphrase to encrypt this {target}."));
                    return None;
                }
                if passphrase != confirm {
                    self.inline_error =
                        Some("Passphrases do not match. Check both fields.".to_owned());
                    return None;
                }
            }
            OperationMode::Decrypt => match &file.kind {
                SelectedFileKind::MlkForDecrypt { key_type, .. } => {
                    if !key_type.is_supported_in_v1() {
                        self.inline_error = key_type.unsupported_notice().map(str::to_owned);
                        return None;
                    }
                    if passphrase.is_empty() {
                        self.inline_error =
                            Some("Enter the passphrase to unlock this file.".to_owned());
                        return None;
                    }
                }
                SelectedFileKind::InvalidForDecrypt { reason } => {
                    self.inline_error = Some(reason.clone());
                    return None;
                }
                SelectedFileKind::PlainForEncrypt { .. }
                | SelectedFileKind::DirectoryForEncrypt { .. } => {
                    self.inline_error =
                        Some("Selected item is not a valid .mlk container.".to_owned());
                    return None;
                }
            },
        }

        let file_clone = file.clone();
        let input_path = file_clone.path.clone();
        let total_bytes = file_clone.size_bytes;
        self.last_input_kind = if file_clone.is_directory() {
            TargetKind::Directory
        } else {
            TargetKind::File
        };
        self.inline_error = None;
        self.phase = FlowPhase::Processing {
            file: file_clone,
            stage: OperationStage::DerivingKey,
            bytes_processed: 0,
            total_bytes,
            cancelling: false,
        };
        Some((self.mode, input_path))
    }

    /// Applies a progress snapshot emitted by the background worker.
    pub fn apply_progress(&mut self, update: ProgressUpdate) {
        if let FlowPhase::Processing {
            stage,
            bytes_processed,
            total_bytes,
            ..
        } = &mut self.phase
        {
            *stage = update.stage;
            *bytes_processed = update.bytes_processed;
            *total_bytes = update.total_bytes;
        }
    }

    /// Marks the active worker as cancelling while waiting for cleanup.
    pub fn request_cancel(&mut self) {
        if let FlowPhase::Processing { cancelling, .. } = &mut self.phase {
            *cancelling = true;
        }
    }

    /// Applies the terminal result of the background worker.
    pub fn finish_processing(&mut self, result: Result<PathBuf, String>) {
        let FlowPhase::Processing { file, .. } = &self.phase else {
            return;
        };
        let file = file.clone();

        match result {
            Ok(output_path) => {
                self.inline_error = None;
                self.phase = FlowPhase::CompletedModal {
                    mode: self.mode,
                    output_path,
                };
            }
            Err(err_msg) => {
                self.phase = FlowPhase::Ready(file);
                self.inline_error = Some(err_msg);
            }
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Formats a [`OperationStage`] into the concise UI stage label.
#[must_use]
pub const fn stage_label(stage: OperationStage, mode: OperationMode) -> &'static str {
    match stage {
        OperationStage::DerivingKey => "Deriving key...",
        OperationStage::Encrypting => "Encrypting...",
        OperationStage::Decrypting => "Decrypting...",
        OperationStage::Finalizing => "Finalizing...",
        _ => match mode {
            OperationMode::Encrypt => "Encrypting...",
            OperationMode::Decrypt => "Decrypting...",
        },
    }
}

/// Computes a clamped `0.0..=1.0` progress ratio without lossy `as` casts.
#[must_use]
pub fn progress_ratio(bytes_processed: u64, total_bytes: u64, stage: OperationStage) -> f32 {
    if matches!(stage, OperationStage::Finalizing) {
        return 1.0;
    }
    if total_bytes == 0 {
        return match stage {
            OperationStage::DerivingKey => 0.12,
            OperationStage::Encrypting | OperationStage::Decrypting => 0.75,
            OperationStage::Finalizing | _ => 1.0,
        };
    }
    let permille = bytes_processed
        .saturating_mul(1000)
        .checked_div(total_bytes)
        .unwrap_or(0)
        .min(1000);
    let permille_u16 = u16::try_from(permille).unwrap_or(1000);
    f32::from(permille_u16) / 1000.0
}

/// Formats a byte count into a clean human-readable string (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes < KIB {
        format!("{bytes} B")
    } else if bytes < MIB {
        format_scaled(bytes, KIB, "KiB")
    } else if bytes < GIB {
        format_scaled(bytes, MIB, "MiB")
    } else {
        format_scaled(bytes, GIB, "GiB")
    }
}

fn format_scaled(bytes: u64, unit: u64, suffix: &str) -> String {
    let whole = bytes / unit;
    let tenths = ((bytes % unit).saturating_mul(10)) / unit;
    format!("{whole}.{tenths} {suffix}")
}

fn display_file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn has_mlk_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("mlk"))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;

    use malaka_core::{Passphrase, encrypt_file};

    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "malaka-desktop-state-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    fn write_sample_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        let mut file = File::create(&path).expect("create sample file");
        file.write_all(bytes).expect("write sample bytes");
        path
    }

    fn write_header_only_mlk(dir: &Path, name: &str, auth_mode: AuthMode) -> PathBuf {
        let path = dir.join(name);
        let header = HeaderInfo::with_params(
            auth_mode,
            65_536,
            3,
            4,
            65_536,
            [0x11_u8; 16],
            [0x22_u8; 16],
        )
        .expect("valid header");
        fs::write(&path, header.to_bytes()).expect("write header bytes");
        path
    }

    #[test]
    fn auto_detects_encrypt_and_decrypt_modes_and_key_type_badges() {
        let dir = test_dir("auto_detect");
        let empty_plain = write_sample_file(&dir, "empty.txt", b"");
        let mut state = AppState::new();
        state.select_file(&empty_plain);
        assert_eq!(state.mode, OperationMode::Encrypt);
        assert!(
            matches!(
                &state.phase,
                FlowPhase::Ready(SelectedFileInfo {
                    kind: SelectedFileKind::PlainForEncrypt { .. },
                    ..
                })
            ),
            "0-byte plain file must be ready for Encrypt"
        );

        let plain = write_sample_file(&dir, "alice.txt", b"hello malaka desktop");

        let mut state = AppState::new();
        state.select_file(&plain);
        assert_eq!(state.mode, OperationMode::Encrypt);
        match &state.phase {
            FlowPhase::Ready(file) => {
                assert_eq!(file.file_name, "alice.txt");
                assert_eq!(
                    file.kind,
                    SelectedFileKind::PlainForEncrypt {
                        predicted_output: dir.join("alice.mlk")
                    }
                );
            }
            other => panic!("expected Ready phase, got {other:?}"),
        }

        let mlk = encrypt_file(&plain, &Passphrase::new("correct-horse-battery-staple"))
            .expect("encrypt sample file");
        state.select_file(&mlk);
        assert_eq!(state.mode, OperationMode::Decrypt);
        match &state.phase {
            FlowPhase::Ready(file) => match &file.kind {
                SelectedFileKind::MlkForDecrypt { key_type, .. } => {
                    assert_eq!(*key_type, KeyTypeBadge::Passphrase);
                    assert!(key_type.is_supported_in_v1());
                }
                other => panic!("expected MlkForDecrypt, got {other:?}"),
            },
            other => panic!("expected Ready phase, got {other:?}"),
        }

        let pin_mlk = write_header_only_mlk(&dir, "pin.mlk", AuthMode::Pin);
        state.select_file(&pin_mlk);
        assert_eq!(state.mode, OperationMode::Decrypt);
        match &state.phase {
            FlowPhase::Ready(file) => match &file.kind {
                SelectedFileKind::MlkForDecrypt { key_type, .. } => {
                    assert_eq!(*key_type, KeyTypeBadge::Pin);
                    assert!(!key_type.is_supported_in_v1());
                    assert!(key_type.unsupported_notice().is_some());
                }
                other => panic!("expected MlkForDecrypt, got {other:?}"),
            },
            other => panic!("expected Ready phase, got {other:?}"),
        }
        state.sync_passphrase_feedback("secret", "");
        assert!(
            !state.can_submit(),
            "PIN container must disable unlock in v1"
        );

        let fido_mlk = write_header_only_mlk(&dir, "fido.mlk", AuthMode::Fido2);
        state.select_file(&fido_mlk);
        assert_eq!(state.mode, OperationMode::Decrypt);
        match &state.phase {
            FlowPhase::Ready(file) => match &file.kind {
                SelectedFileKind::MlkForDecrypt { key_type, .. } => {
                    assert_eq!(*key_type, KeyTypeBadge::Fido2Usb);
                    assert!(!key_type.is_supported_in_v1());
                    assert!(key_type.unsupported_notice().is_some());
                }
                other => panic!("expected MlkForDecrypt, got {other:?}"),
            },
            other => panic!("expected Ready phase, got {other:?}"),
        }
        assert!(
            !state.can_submit(),
            "FIDO2 USB container must disable unlock in v1"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_directories_and_oversized_files_inline() {
        let dir = test_dir("validation");
        let sub = dir.join("photos");
        fs::create_dir_all(&sub).expect("create subfolder");
        let _ = write_sample_file(&sub, "a.txt", b"hello");
        let _ = write_sample_file(&sub, "b.txt", b"world!!");

        // Directories ARE accepted in Encrypt mode.
        let mut state = AppState::new();
        state.select_file(&sub);
        assert_eq!(state.mode, OperationMode::Encrypt);
        assert!(state.inline_error.is_none());
        assert_eq!(state.action_label(), "Lock Folder");
        match &state.phase {
            FlowPhase::Ready(file) => {
                assert!(file.is_directory());
                assert_eq!(file.file_name, "photos");
                assert_eq!(file.size_bytes, 12);
                assert_eq!(
                    file.kind,
                    SelectedFileKind::DirectoryForEncrypt {
                        file_count: 2,
                        predicted_output: dir.join("photos.mlk"),
                    }
                );
            }
            other => panic!("expected Ready DirectoryForEncrypt, got {other:?}"),
        }

        // Switching to Decrypt while holding a directory marks it InvalidForDecrypt.
        state.set_mode(OperationMode::Decrypt);
        assert!(matches!(
            &state.phase,
            FlowPhase::Ready(SelectedFileInfo {
                kind: SelectedFileKind::InvalidForDecrypt { reason },
                ..
            }) if reason.contains("Folders cannot be decrypted")
        ));
        state.sync_passphrase_feedback("some-passphrase", "");
        assert!(
            !state.can_submit(),
            "directory in Decrypt mode must not be submittable"
        );

        // Switching back to Encrypt restores DirectoryForEncrypt.
        state.set_mode(OperationMode::Encrypt);
        assert!(matches!(
            &state.phase,
            FlowPhase::Ready(SelectedFileInfo {
                kind: SelectedFileKind::DirectoryForEncrypt { file_count: 2, .. },
                ..
            })
        ));

        // Selecting a directory directly in Decrypt mode rejects inline.
        state.reset_to_idle();
        state.set_mode(OperationMode::Decrypt);
        state.select_file(&sub);
        assert_eq!(state.phase, FlowPhase::Idle);
        assert!(
            state
                .inline_error
                .as_deref()
                .is_some_and(|msg| msg.contains("Folders cannot be decrypted")),
            "expected directory decrypt error, got {:?}",
            state.inline_error
        );

        // Oversized single files are still rejected inline.
        state.set_mode(OperationMode::Encrypt);
        let big = dir.join("too_big.bin");
        let big_file = File::create(&big).expect("create sparse file");
        big_file
            .set_len(MAX_FILE_SIZE + 1)
            .expect("extend sparse file");
        state.select_file(&big);
        assert_eq!(state.phase, FlowPhase::Idle);
        assert!(
            state
                .inline_error
                .as_deref()
                .is_some_and(|msg| msg.contains("exceeds")),
            "expected 1 GiB size guard error, got {:?}",
            state.inline_error
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strength_meter_and_passphrase_mismatch_guard() {
        let dir = test_dir("strength_and_mismatch");
        let plain = write_sample_file(&dir, "doc.txt", b"payload");
        let mut state = AppState::new();
        state.select_file(&plain);

        state.sync_passphrase_feedback("password123", "password123");
        assert!(state.strength.is_weak_warning());
        assert!(
            state.can_submit(),
            "weak passphrase should warn without hard-blocking"
        );

        state.sync_passphrase_feedback("correct-horse-battery-staple", "mismatch");
        assert!(state.strength.score >= 3);
        assert!(!state.passphrases_match);
        assert!(!state.can_submit(), "mismatched confirm must block submit");
        assert!(
            state
                .try_begin_processing("correct-horse-battery-staple", "mismatch")
                .is_none()
        );
        assert!(
            state
                .inline_error
                .as_deref()
                .is_some_and(|msg| msg.contains("do not match")),
            "expected mismatch error, got {:?}",
            state.inline_error
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn processing_cancel_and_completion_modal_transitions() {
        let dir = test_dir("transitions");
        let plain = write_sample_file(&dir, "notes.txt", b"secret notes");
        let mut state = AppState::new();
        state.select_file(&plain);

        let started = state.try_begin_processing("strong-pass-phrase-99", "strong-pass-phrase-99");
        assert_eq!(started, Some((OperationMode::Encrypt, plain.clone())));
        assert!(matches!(state.phase, FlowPhase::Processing { .. }));

        let mut captured_updates = Vec::new();
        let _ = malaka_core::encrypt_file_with_progress(
            &plain,
            &Passphrase::new("strong-pass-phrase-99"),
            &std::sync::atomic::AtomicBool::new(false),
            |update| captured_updates.push(update),
        )
        .expect("capture real progress updates");
        assert!(
            !captured_updates.is_empty(),
            "encrypt_file_with_progress should emit progress updates"
        );
        for update in captured_updates {
            state.apply_progress(update);
        }
        assert!(matches!(
            state.phase,
            FlowPhase::Processing {
                stage: OperationStage::Finalizing,
                bytes_processed: 12,
                total_bytes: 12,
                cancelling: false,
                ..
            }
        ));

        state.request_cancel();
        assert!(matches!(
            state.phase,
            FlowPhase::Processing {
                cancelling: true,
                ..
            }
        ));

        state.finish_processing(Err(MalakaError::Cancelled.to_string()));
        assert!(matches!(state.phase, FlowPhase::Ready(_)));
        assert_eq!(state.inline_error.as_deref(), Some("operation cancelled"));

        // Re-run and complete cleanly -> mandatory completion modal -> OK dismisses to Idle.
        let started_again =
            state.try_begin_processing("strong-pass-phrase-99", "strong-pass-phrase-99");
        assert!(started_again.is_some());

        let out = dir.join("notes.mlk");
        state.finish_processing(Ok(out.clone()));
        assert_eq!(
            state.phase,
            FlowPhase::CompletedModal {
                mode: OperationMode::Encrypt,
                output_path: out,
            }
        );

        // Selecting another file while modal is open is ignored until OK is pressed.
        state.select_file(&plain);
        assert!(matches!(state.phase, FlowPhase::CompletedModal { .. }));

        state.dismiss_completion_modal();
        assert_eq!(state.phase, FlowPhase::Idle);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn picker_prompt_matches_mode_and_target() {
        let dir = test_dir("picker_prompt");
        let plain = write_sample_file(&dir, "plain.txt", b"hello");
        let mlk = write_header_only_mlk(&dir, "vault.mlk", AuthMode::Passphrase);

        let mut state = AppState::new();
        assert_eq!(state.mode.picker_prompt(TargetKind::File), "Select");
        assert_eq!(state.mode.picker_prompt(TargetKind::Directory), "Select");

        state.set_mode(OperationMode::Decrypt);
        assert_eq!(state.mode.picker_prompt(TargetKind::File), "Select .mlk");
        assert_eq!(state.mode.picker_prompt(TargetKind::Directory), "Select");

        state.select_file(&plain);
        assert_eq!(state.mode, OperationMode::Encrypt);
        assert_eq!(state.mode.picker_prompt(TargetKind::File), "Select");

        state.select_file(&mlk);
        assert_eq!(state.mode, OperationMode::Decrypt);
        assert_eq!(state.mode.picker_prompt(TargetKind::File), "Select .mlk");

        let _ = fs::remove_dir_all(&dir);
    }
}
