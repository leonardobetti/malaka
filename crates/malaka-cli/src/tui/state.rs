//! Interactive TUI state machine, keyboard/mouse transitions, and background worker dispatch.

use std::cmp::Ordering as CmpOrdering;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use malaka_core::naming::validate_lock_input;
use malaka_core::{
    AuthMode, DirectoryScan, EncryptOptions, HeaderInfo, MalakaError, OperationStage, Passphrase,
    PassphraseStrength, ProgressUpdate, decrypt_file_with_progress, encrypt_path_with_options,
    evaluate_passphrase, inspect_file, resolve_lock_output_path, scan_directory,
};
use ratatui::layout::Rect;
use zeroize::Zeroizing;

use crate::commands::key_type_label;

/// Top-level TUI mode tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Encrypt a single file to `.mlk`.
    Encrypt,
    /// Decrypt an `.mlk` file back to its original name.
    Decrypt,
    /// Inspect an `.mlk` file header without a passphrase.
    Inspect,
}

impl Mode {
    /// All modes in tab-bar order.
    pub(crate) const ALL: [Self; 3] = [Self::Encrypt, Self::Decrypt, Self::Inspect];

    /// Human-readable tab label.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Encrypt => "Encrypt",
            Self::Decrypt => "Decrypt",
            Self::Inspect => "Inspect",
        }
    }

    /// Advances to the next mode tab, wrapping around.
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Encrypt => Self::Decrypt,
            Self::Decrypt => Self::Inspect,
            Self::Inspect => Self::Encrypt,
        }
    }

    /// Moves to the previous mode tab, wrapping around.
    pub(crate) const fn prev(self) -> Self {
        match self {
            Self::Encrypt => Self::Inspect,
            Self::Decrypt => Self::Encrypt,
            Self::Inspect => Self::Decrypt,
        }
    }
}

/// Cryptographic operation kind for worker dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperationKind {
    /// Encryption (`lock`).
    Encrypt,
    /// Decryption (`unlock`).
    Decrypt,
}

/// Passphrase visibility state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaskMode {
    /// Display `•` bullets instead of plaintext characters.
    Masked,
    /// Display raw characters when toggled explicitly by the user.
    Visible,
}

impl MaskMode {
    /// Flips between masked and visible states.
    pub(crate) const fn toggle(self) -> Self {
        match self {
            Self::Masked => Self::Visible,
            Self::Visible => Self::Masked,
        }
    }
}

/// Focus target inside the file-browser screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrowseFocus {
    /// Navigating the directory entry list.
    FileList,
    /// Editing the manual file/directory path input bar.
    ManualPath,
}

/// Focus target inside the passphrase entry screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassphraseField {
    /// Primary passphrase input box.
    Primary,
    /// Confirmation passphrase input box (Encrypt only).
    Confirm,
    /// Interactive `[Show/Hide]` mask toggle button.
    MaskToggle,
}

/// Directory entry classification in the file picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    /// Parent directory (`..`).
    ParentDir,
    /// Subdirectory.
    Directory,
    /// Regular file.
    File,
}

/// A single entry displayed in the TUI local directory picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirEntryItem {
    /// Display filename.
    pub(crate) name: String,
    /// Full path on disk.
    pub(crate) path: PathBuf,
    /// Entry classification.
    pub(crate) kind: EntryKind,
    /// File size in bytes (`0` for directories).
    pub(crate) size_bytes: u64,
    /// Whether the filename ends with `.mlk` (case-insensitive).
    pub(crate) is_mlk: bool,
}

/// Result of auto-inspecting the currently highlighted file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeaderPreview {
    /// Valid `.mlk` header parsed without passphrase.
    Valid {
        /// File path inspected.
        path: PathBuf,
        /// Parsed header metadata.
        header: HeaderInfo,
    },
    /// Inspection failed for a highlighted `.mlk` or inspected file.
    Invalid {
        /// File path inspected.
        path: PathBuf,
        /// Human-readable error summary.
        reason: String,
    },
}

/// State for the passphrase entry modal/screen.
pub(crate) struct PassphrasePromptState {
    /// Encrypt or Decrypt operation.
    pub(crate) kind: OperationKind,
    /// Selected input file or folder path.
    pub(crate) input_path: PathBuf,
    /// Input file size (or total scanned directory bytes) in bytes.
    pub(crate) file_size: u64,
    /// File count when encrypting a directory (`None` for single files).
    pub(crate) dir_file_count: Option<usize>,
    /// Preview output path for Encrypt.
    pub(crate) output_preview: Option<PathBuf>,
    /// Inspected `.mlk` header for Decrypt (provides the Key Type badge).
    pub(crate) header_info: Option<HeaderInfo>,
    /// Primary passphrase stored in `Zeroizing<String>`.
    pub(crate) passphrase: Zeroizing<String>,
    /// Confirmation passphrase stored in `Zeroizing<String>`.
    pub(crate) confirm: Zeroizing<String>,
    /// Live `zxcvbn` strength score updated on every keystroke.
    pub(crate) strength: PassphraseStrength,
    /// Currently focused input field or toggle button.
    pub(crate) active_field: PassphraseField,
    /// Whether characters are masked.
    pub(crate) mask: MaskMode,
    /// Inline validation feedback (e.g., mismatch or empty passphrase).
    pub(crate) inline_error: Option<String>,
}

impl fmt::Debug for PassphrasePromptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphrasePromptState")
            .field("kind", &self.kind)
            .field("input_path", &self.input_path)
            .field("file_size", &self.file_size)
            .field("dir_file_count", &self.dir_file_count)
            .field("output_preview", &self.output_preview)
            .field("header_info", &self.header_info)
            .field("passphrase", &"[REDACTED]")
            .field("confirm", &"[REDACTED]")
            .field("active_field", &self.active_field)
            .field("mask", &self.mask)
            .field("inline_error", &self.inline_error)
            .finish_non_exhaustive()
    }
}

impl PassphrasePromptState {
    fn new_encrypt(
        input_path: PathBuf,
        file_size: u64,
        dir_file_count: Option<usize>,
        output_preview: PathBuf,
    ) -> Self {
        Self {
            kind: OperationKind::Encrypt,
            input_path,
            file_size,
            dir_file_count,
            output_preview: Some(output_preview),
            header_info: None,
            passphrase: Zeroizing::new(String::with_capacity(256)),
            confirm: Zeroizing::new(String::with_capacity(256)),
            strength: evaluate_passphrase(""),
            active_field: PassphraseField::Primary,
            mask: MaskMode::Masked,
            inline_error: None,
        }
    }

    fn new_encrypt_dir(input_path: PathBuf, scan: &DirectoryScan, output_preview: PathBuf) -> Self {
        Self::new_encrypt(
            input_path,
            scan.total_bytes,
            Some(scan.file_count),
            output_preview,
        )
    }

    fn new_decrypt(input_path: PathBuf, file_size: u64, header_info: HeaderInfo) -> Self {
        Self {
            kind: OperationKind::Decrypt,
            input_path,
            file_size,
            dir_file_count: None,
            output_preview: None,
            header_info: Some(header_info),
            passphrase: Zeroizing::new(String::with_capacity(256)),
            confirm: Zeroizing::new(String::with_capacity(256)),
            strength: evaluate_passphrase(""),
            active_field: PassphraseField::Primary,
            mask: MaskMode::Masked,
            inline_error: None,
        }
    }

    fn cycle_field_forward(&mut self) {
        self.active_field = match (self.kind, self.active_field) {
            (OperationKind::Encrypt, PassphraseField::Primary) => PassphraseField::Confirm,
            (OperationKind::Encrypt, PassphraseField::Confirm) => PassphraseField::MaskToggle,
            (OperationKind::Encrypt | OperationKind::Decrypt, PassphraseField::MaskToggle) => {
                PassphraseField::Primary
            }
            (OperationKind::Decrypt, PassphraseField::Primary | PassphraseField::Confirm) => {
                PassphraseField::MaskToggle
            }
        };
    }

    fn cycle_field_backward(&mut self) {
        self.active_field = match (self.kind, self.active_field) {
            (OperationKind::Encrypt | OperationKind::Decrypt, PassphraseField::Primary) => {
                PassphraseField::MaskToggle
            }
            (OperationKind::Encrypt, PassphraseField::Confirm) => PassphraseField::Primary,
            (OperationKind::Encrypt, PassphraseField::MaskToggle) => PassphraseField::Confirm,
            (OperationKind::Decrypt, PassphraseField::Confirm | PassphraseField::MaskToggle) => {
                PassphraseField::Primary
            }
        };
    }

    fn push_char(&mut self, ch: char) {
        match self.active_field {
            PassphraseField::Primary => {
                self.passphrase.push(ch);
                if self.kind == OperationKind::Encrypt {
                    self.strength = evaluate_passphrase(self.passphrase.as_str());
                }
                self.inline_error = None;
            }
            PassphraseField::Confirm => {
                self.confirm.push(ch);
                self.inline_error = None;
            }
            PassphraseField::MaskToggle => {
                if ch == ' ' {
                    self.mask = self.mask.toggle();
                }
            }
        }
    }

    fn pop_char(&mut self) {
        match self.active_field {
            PassphraseField::Primary => {
                self.passphrase.pop();
                if self.kind == OperationKind::Encrypt {
                    self.strength = evaluate_passphrase(self.passphrase.as_str());
                }
                self.inline_error = None;
            }
            PassphraseField::Confirm => {
                self.confirm.pop();
                self.inline_error = None;
            }
            PassphraseField::MaskToggle => {}
        }
    }
}

/// Messages sent from the background crypto worker thread to the TUI loop.
pub(crate) enum WorkerMessage {
    /// Progress snapshot update.
    Progress(ProgressUpdate),
    /// Operation finished with output path or error.
    Finished(Result<PathBuf, MalakaError>),
}

/// Progress snapshot stored in [`ProcessingState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProgressSnapshot {
    /// Current processing stage.
    pub(crate) stage: OperationStage,
    /// Payload bytes processed so far.
    pub(crate) bytes_processed: u64,
    /// Total expected input bytes.
    pub(crate) total_bytes: u64,
}

impl From<ProgressUpdate> for ProgressSnapshot {
    fn from(update: ProgressUpdate) -> Self {
        Self {
            stage: update.stage,
            bytes_processed: update.bytes_processed,
            total_bytes: update.total_bytes,
        }
    }
}

/// State while encrypting or decrypting on a background worker thread.
pub(crate) struct ProcessingState {
    /// Encrypt or Decrypt operation.
    pub(crate) kind: OperationKind,
    /// Input file path.
    pub(crate) input_path: PathBuf,
    /// Latest progress snapshot.
    pub(crate) progress: ProgressSnapshot,
    /// Cooperative cancellation flag shared with `malaka-core`.
    pub(crate) cancel_flag: Arc<AtomicBool>,
    /// Whether the user has already pressed `Esc` to cancel.
    pub(crate) cancel_requested: bool,
    /// Animation tick counter for spinner rendering.
    pub(crate) tick: u64,
    /// Receiver from the background worker thread.
    worker_rx: Receiver<WorkerMessage>,
    /// Join handle so dropping `ProcessingState` signals cancel and joins cleanly.
    join_handle: Option<thread::JoinHandle<()>>,
}

impl Drop for ProcessingState {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl fmt::Debug for ProcessingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessingState")
            .field("kind", &self.kind)
            .field("input_path", &self.input_path)
            .field("progress", &self.progress)
            .field("cancel_requested", &self.cancel_requested)
            .field("tick", &self.tick)
            .finish_non_exhaustive()
    }
}

/// Mandatory OK completion dialog state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompletionState {
    /// Encrypt or Decrypt operation that completed.
    pub(crate) kind: OperationKind,
    /// Original input file path (untouched).
    pub(crate) input_path: PathBuf,
    /// Newly created output file path.
    pub(crate) output_path: PathBuf,
    /// Rendered hit-test area of the `[ OK ]` button for mouse clicks.
    pub(crate) ok_button_area: Option<Rect>,
}

/// Retry metadata stored when an error occurs during passphrase operation (never stores secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetryContext {
    pub(crate) kind: OperationKind,
    pub(crate) input_path: PathBuf,
    pub(crate) file_size: u64,
    pub(crate) dir_file_count: Option<usize>,
    pub(crate) output_preview: Option<PathBuf>,
    pub(crate) header_info: Option<HeaderInfo>,
}

/// Error modal state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ErrorModalState {
    /// Dialog title.
    pub(crate) title: String,
    /// User-facing error details.
    pub(crate) message: String,
    /// Optional context to return to a fresh passphrase prompt on retry.
    pub(crate) retry: Option<RetryContext>,
    /// Rendered hit-test area of the `[ OK / Retry ]` button.
    pub(crate) ok_button_area: Option<Rect>,
}

/// Detailed `.mlk` header inspection screen state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InspectDetailState {
    /// Inspected `.mlk` file path.
    pub(crate) file_path: PathBuf,
    /// Parsed 56-byte header.
    pub(crate) header: HeaderInfo,
}

/// Active screen within the TUI state machine.
#[derive(Debug)]
pub(crate) enum Screen {
    /// Browsing files and previewing `.mlk` headers.
    Browse,
    /// Entering passphrase (and confirm + live `zxcvbn` meter on Encrypt).
    EnterPassphrase(PassphrasePromptState),
    /// Running encryption/decryption in background thread with cancel support.
    Processing(ProcessingState),
    /// Mandatory OK completion dialog.
    Completed(CompletionState),
    /// Error modal dialog.
    ErrorModal(ErrorModalState),
    /// Full header inspection summary card.
    InspectDetail(InspectDetailState),
}

/// Control flow signal returned by event handlers to the TUI event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopControl {
    /// Continue running the event loop.
    Continue,
    /// Exit the TUI cleanly.
    Quit,
}

/// Root TUI application state.
#[derive(Debug)]
pub(crate) struct AppState {
    /// Currently selected top-level mode tab.
    pub(crate) mode: Mode,
    /// Current active screen.
    pub(crate) screen: Screen,
    /// Current directory displayed in the file picker.
    pub(crate) current_dir: PathBuf,
    /// Directory entries in `current_dir`.
    pub(crate) entries: Vec<DirEntryItem>,
    /// Currently highlighted index inside `entries`.
    pub(crate) selected_index: usize,
    /// Focus within the Browse screen.
    pub(crate) browse_focus: BrowseFocus,
    /// Text buffer for manual path editing.
    pub(crate) manual_path: String,
    /// Auto-inspected header preview for the highlighted file.
    pub(crate) preview_header: Option<HeaderPreview>,
    /// Transient inline banner message (errors or cancellation confirmation).
    pub(crate) status_banner: Option<StatusBanner>,
    /// Hit-test rectangles for clickable mode tabs `[Encrypt, Decrypt, Inspect]`.
    pub(crate) tab_areas: [Option<Rect>; 3],
}

/// Inline status banner displayed at the bottom of the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusBanner {
    /// Banner severity.
    pub(crate) level: BannerLevel,
    /// Human-readable message.
    pub(crate) text: String,
}

/// Severity level for status banners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BannerLevel {
    /// Warning notice.
    Warning,
    /// Error notice.
    Error,
}

impl AppState {
    /// Creates a new TUI state rooted at `start_dir`.
    pub(crate) fn new(start_dir: PathBuf) -> Self {
        let canonical = fs::canonicalize(&start_dir).unwrap_or(start_dir);
        let mut state = Self {
            mode: Mode::Encrypt,
            screen: Screen::Browse,
            current_dir: canonical,
            entries: Vec::new(),
            selected_index: 0,
            browse_focus: BrowseFocus::FileList,
            manual_path: String::new(),
            preview_header: None,
            status_banner: None,
            tab_areas: [None, None, None],
        };
        state.reload_directory();
        state
    }

    /// Reloads entries for `self.current_dir` and refreshes the live header preview.
    pub(crate) fn reload_directory(&mut self) {
        self.entries = load_directory_entries(&self.current_dir, self.mode);
        if self.selected_index >= self.entries.len() {
            self.selected_index = self.entries.len().saturating_sub(1);
        }
        self.refresh_preview_for_selection();
    }

    /// Inspects the highlighted entry if relevant so the Key Type badge shows immediately.
    pub(crate) fn refresh_preview_for_selection(&mut self) {
        let Some(item) = self.entries.get(self.selected_index) else {
            self.preview_header = None;
            return;
        };
        if item.kind != EntryKind::File {
            self.preview_header = None;
            return;
        }
        let should_inspect = item.is_mlk || self.mode == Mode::Inspect;
        if !should_inspect {
            self.preview_header = None;
            return;
        }
        match inspect_file(&item.path) {
            Ok(header) => {
                self.preview_header = Some(HeaderPreview::Valid {
                    path: item.path.clone(),
                    header,
                });
            }
            Err(err) => {
                self.preview_header = Some(HeaderPreview::Invalid {
                    path: item.path.clone(),
                    reason: err.to_string(),
                });
            }
        }
    }

    /// Switches mode tab, reloads filtered directory entries, and updates preview state.
    pub(crate) fn set_mode(&mut self, mode: Mode) {
        if self.mode != mode {
            self.mode = mode;
            self.status_banner = None;
            self.reload_directory();
        }
    }

    /// Polls any active background worker for progress updates or completion.
    pub(crate) fn poll_worker(&mut self) {
        let mut completion: Option<(OperationKind, PathBuf, Result<PathBuf, MalakaError>)> = None;
        if let Screen::Processing(proc_state) = &mut self.screen {
            loop {
                match proc_state.worker_rx.try_recv() {
                    Ok(WorkerMessage::Progress(update)) => {
                        proc_state.progress = ProgressSnapshot::from(update);
                    }
                    Ok(WorkerMessage::Finished(result)) => {
                        completion = Some((proc_state.kind, proc_state.input_path.clone(), result));
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        completion = Some((
                            proc_state.kind,
                            proc_state.input_path.clone(),
                            Err(MalakaError::Io(std::io::Error::other(
                                "background worker terminated unexpectedly",
                            ))),
                        ));
                        break;
                    }
                }
            }
        }

        if let Some((kind, input_path, result)) = completion {
            self.apply_worker_result(kind, input_path, result);
        }
    }

    /// Advances animation tick while processing.
    pub(crate) fn on_tick(&mut self) {
        if let Screen::Processing(proc_state) = &mut self.screen {
            proc_state.tick = proc_state.tick.wrapping_add(1);
        }
    }

    fn apply_worker_result(
        &mut self,
        kind: OperationKind,
        input_path: PathBuf,
        result: Result<PathBuf, MalakaError>,
    ) {
        match result {
            Ok(output_path) => {
                self.status_banner = None;
                self.screen = Screen::Completed(CompletionState {
                    kind,
                    input_path,
                    output_path,
                    ok_button_area: None,
                });
            }
            Err(MalakaError::Cancelled) => {
                self.screen = Screen::Browse;
                self.reload_directory();
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Warning,
                    text: "Operation cancelled. Temporary files were removed.".to_owned(),
                });
            }
            Err(err) => {
                let retry = build_retry_context(kind, &input_path);
                let title = match kind {
                    OperationKind::Encrypt => "Encryption Failed".to_owned(),
                    OperationKind::Decrypt => "Decryption Failed".to_owned(),
                };
                self.screen = Screen::ErrorModal(ErrorModalState {
                    title,
                    message: err.to_string(),
                    retry,
                    ok_button_area: None,
                });
            }
        }
    }

    /// Handles a keyboard event and updates state.
    pub(crate) fn handle_key(&mut self, key: KeyEvent) -> LoopControl {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if let Screen::Processing(proc_state) = &mut self.screen {
                proc_state.cancel_flag.store(true, Ordering::Release);
                proc_state.cancel_requested = true;
                return LoopControl::Continue;
            }
            return LoopControl::Quit;
        }

        match &self.screen {
            Screen::Browse => self.handle_browse_key(key),
            Screen::EnterPassphrase(_) => self.handle_passphrase_key(key),
            Screen::Processing(_) => self.handle_processing_key(key),
            Screen::Completed(_) => self.handle_completed_key(key),
            Screen::ErrorModal(_) => self.handle_error_key(key),
            Screen::InspectDetail(_) => self.handle_inspect_detail_key(key),
        }
    }

    /// Handles mouse clicks (for `[ OK ]` modal button and mode tabs).
    pub(crate) fn handle_mouse(&mut self, mouse: MouseEvent) {
        if mouse.kind != MouseEventKind::Down(MouseButton::Left) {
            return;
        }
        let col = mouse.column;
        let row = mouse.row;

        match &mut self.screen {
            Screen::Completed(done) => {
                if done
                    .ok_button_area
                    .is_some_and(|rect| rect_contains(rect, col, row))
                {
                    self.dismiss_completion();
                }
            }
            Screen::ErrorModal(err) => {
                if err
                    .ok_button_area
                    .is_some_and(|rect| rect_contains(rect, col, row))
                {
                    self.dismiss_error_to_browse();
                }
            }
            Screen::Browse => {
                for (idx, area) in self.tab_areas.iter().enumerate() {
                    if area.is_some_and(|rect| rect_contains(rect, col, row))
                        && let Some(&mode) = Mode::ALL.get(idx)
                    {
                        self.set_mode(mode);
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_browse_key(&mut self, key: KeyEvent) -> LoopControl {
        match self.browse_focus {
            BrowseFocus::ManualPath => self.handle_manual_path_key(key),
            BrowseFocus::FileList => self.handle_file_list_key(key),
        }
    }

    fn handle_manual_path_key(&mut self, key: KeyEvent) -> LoopControl {
        match key.code {
            KeyCode::Esc => {
                self.browse_focus = BrowseFocus::FileList;
                self.status_banner = None;
            }
            KeyCode::Enter => {
                let candidate = PathBuf::from(self.manual_path.trim());
                if candidate.as_os_str().is_empty() {
                    self.status_banner = Some(StatusBanner {
                        level: BannerLevel::Error,
                        text: "Enter a file or directory path first.".to_owned(),
                    });
                    return LoopControl::Continue;
                }
                let resolved = if candidate.is_absolute() {
                    candidate
                } else {
                    self.current_dir.join(candidate)
                };
                self.browse_focus = BrowseFocus::FileList;
                self.open_or_select_path(&resolved, SelectionOrigin::ManualInput);
            }
            KeyCode::Backspace => {
                self.manual_path.pop();
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.manual_path.push(ch);
            }
            _ => {}
        }
        LoopControl::Continue
    }

    fn handle_file_list_key(&mut self, key: KeyEvent) -> LoopControl {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return LoopControl::Quit,
            KeyCode::Tab | KeyCode::Right => {
                self.set_mode(self.mode.next());
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.set_mode(self.mode.prev());
            }
            KeyCode::Char('1') => self.set_mode(Mode::Encrypt),
            KeyCode::Char('2') => self.set_mode(Mode::Decrypt),
            KeyCode::Char('3') => self.set_mode(Mode::Inspect),
            KeyCode::Char('p' | '/') => {
                self.browse_focus = BrowseFocus::ManualPath;
                self.manual_path = self.current_dir.display().to_string();
                self.status_banner = None;
            }
            KeyCode::Char('r') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.reload_directory();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.selected_index > 0 {
                    self.selected_index -= 1;
                    self.refresh_preview_for_selection();
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected_index + 1 < self.entries.len() {
                    self.selected_index += 1;
                    self.refresh_preview_for_selection();
                }
            }
            KeyCode::Backspace => {
                if let Some(parent) = self.current_dir.parent() {
                    self.current_dir = parent.to_path_buf();
                    self.selected_index = 0;
                    self.status_banner = None;
                    self.reload_directory();
                }
            }
            KeyCode::Char(' ') if self.mode == Mode::Encrypt => {
                if let Some(item) = self.entries.get(self.selected_index).cloned()
                    && item.kind == EntryKind::Directory
                {
                    self.begin_encrypt_directory(&item.path);
                }
            }
            KeyCode::Enter => {
                if let Some(item) = self.entries.get(self.selected_index).cloned() {
                    self.open_or_select_path(&item.path, SelectionOrigin::FilePicker);
                }
            }
            _ => {}
        }
        LoopControl::Continue
    }

    /// Selects a file or navigates into a directory according to the active mode.
    pub(crate) fn open_or_select_path(&mut self, path: &Path, origin: SelectionOrigin) {
        self.status_banner = None;
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: format!("Cannot access '{}': {err}", path.display()),
                });
                return;
            }
        };

        if meta.is_dir() {
            match origin {
                SelectionOrigin::FilePicker => {
                    self.current_dir =
                        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
                    self.selected_index = 0;
                    self.reload_directory();
                }
                SelectionOrigin::ManualInput => {
                    if self.mode == Mode::Encrypt {
                        self.begin_encrypt_directory(path);
                    } else {
                        self.status_banner = Some(StatusBanner {
                            level: BannerLevel::Error,
                            text: "Folders cannot be decrypted or inspected directly. Select an .mlk file."
                                .to_owned(),
                        });
                    }
                }
            }
            return;
        }

        match self.mode {
            Mode::Encrypt => self.begin_encrypt_selection(path),
            Mode::Decrypt => self.begin_decrypt_selection(path),
            Mode::Inspect => self.begin_inspect_selection(path),
        }
    }

    fn begin_encrypt_selection(&mut self, path: &Path) {
        let validated = match validate_lock_input(path) {
            Ok(info) => info,
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: err.to_string(),
                });
                return;
            }
        };

        let output_preview = match resolve_lock_output_path(path) {
            Ok(out) => out,
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: err.to_string(),
                });
                return;
            }
        };

        self.screen = Screen::EnterPassphrase(PassphrasePromptState::new_encrypt(
            path.to_path_buf(),
            validated.size_bytes,
            None,
            output_preview,
        ));
    }

    fn begin_encrypt_directory(&mut self, path: &Path) {
        let scan = match scan_directory(path) {
            Ok(info) => info,
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: err.to_string(),
                });
                return;
            }
        };

        let output_preview = match resolve_lock_output_path(path) {
            Ok(out) => out,
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: err.to_string(),
                });
                return;
            }
        };

        self.screen = Screen::EnterPassphrase(PassphrasePromptState::new_encrypt_dir(
            path.to_path_buf(),
            &scan,
            output_preview,
        ));
    }

    fn begin_decrypt_selection(&mut self, path: &Path) {
        let header = match inspect_file(path) {
            Ok(info) => info,
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: format!("Cannot inspect '{}': {err}", path.display()),
                });
                return;
            }
        };

        if header.auth_mode != AuthMode::Passphrase {
            let label = key_type_label(header.auth_mode);
            self.preview_header = Some(HeaderPreview::Valid {
                path: path.to_path_buf(),
                header: header.clone(),
            });
            self.screen = Screen::InspectDetail(InspectDetailState {
                file_path: path.to_path_buf(),
                header,
            });
            self.status_banner = Some(StatusBanner {
                level: BannerLevel::Warning,
                text: format!(
                    "Detected Key Type '{label}' (Release 2) — unlock is not supported in v1."
                ),
            });
            return;
        }

        let size_bytes = fs::metadata(path).map_or(0, |m| m.len());
        self.screen = Screen::EnterPassphrase(PassphrasePromptState::new_decrypt(
            path.to_path_buf(),
            size_bytes,
            header,
        ));
    }

    fn begin_inspect_selection(&mut self, path: &Path) {
        match inspect_file(path) {
            Ok(header) => {
                self.screen = Screen::InspectDetail(InspectDetailState {
                    file_path: path.to_path_buf(),
                    header,
                });
            }
            Err(err) => {
                self.status_banner = Some(StatusBanner {
                    level: BannerLevel::Error,
                    text: format!("Cannot inspect '{}': {err}", path.display()),
                });
            }
        }
    }

    fn handle_passphrase_key(&mut self, key: KeyEvent) -> LoopControl {
        enum PromptAction {
            None,
            Back,
            Submit,
        }

        let action = {
            let Screen::EnterPassphrase(prompt) = &mut self.screen else {
                return LoopControl::Continue;
            };

            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('r') {
                prompt.mask = prompt.mask.toggle();
                PromptAction::None
            } else {
                match key.code {
                    KeyCode::Esc => PromptAction::Back,
                    KeyCode::Tab | KeyCode::Down => {
                        prompt.cycle_field_forward();
                        PromptAction::None
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        prompt.cycle_field_backward();
                        PromptAction::None
                    }
                    KeyCode::Enter => {
                        if prompt.active_field == PassphraseField::MaskToggle {
                            prompt.mask = prompt.mask.toggle();
                            PromptAction::None
                        } else if prompt.kind == OperationKind::Encrypt
                            && prompt.active_field == PassphraseField::Primary
                            && prompt.confirm.is_empty()
                            && !prompt.passphrase.is_empty()
                        {
                            prompt.active_field = PassphraseField::Confirm;
                            PromptAction::None
                        } else {
                            PromptAction::Submit
                        }
                    }
                    KeyCode::Backspace => {
                        prompt.pop_char();
                        PromptAction::None
                    }
                    KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        prompt.push_char(ch);
                        PromptAction::None
                    }
                    _ => PromptAction::None,
                }
            }
        };

        match action {
            PromptAction::None => {}
            PromptAction::Back => {
                self.screen = Screen::Browse;
                self.refresh_preview_for_selection();
            }
            PromptAction::Submit => self.try_submit_passphrase(),
        }
        LoopControl::Continue
    }

    fn try_submit_passphrase(&mut self) {
        let Screen::EnterPassphrase(prompt) = &mut self.screen else {
            return;
        };

        if prompt.passphrase.is_empty() {
            prompt.inline_error = Some("Passphrase cannot be empty.".to_owned());
            return;
        }
        if prompt.kind == OperationKind::Encrypt
            && prompt.passphrase.as_str() != prompt.confirm.as_str()
        {
            prompt.inline_error = Some("Passphrases do not match.".to_owned());
            return;
        }

        let kind = prompt.kind;
        let input_path = prompt.input_path.clone();
        let file_size = prompt.file_size;
        let passphrase = Passphrase::from(std::mem::take(&mut *prompt.passphrase));

        self.start_worker(kind, input_path, file_size, passphrase);
    }

    fn start_worker(
        &mut self,
        kind: OperationKind,
        input_path: PathBuf,
        file_size: u64,
        passphrase: Passphrase,
    ) {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel_flag);
        let (tx, rx) = mpsc::channel();
        let worker_input = input_path.clone();

        let join_handle = thread::Builder::new()
            .name("malaka-tui-worker".to_owned())
            .spawn(move || {
                let progress_tx = tx.clone();
                let result = match kind {
                    OperationKind::Encrypt => encrypt_path_with_options(
                        &worker_input,
                        &passphrase,
                        EncryptOptions::default(),
                        &worker_cancel,
                        |update| {
                            let _ = progress_tx.send(WorkerMessage::Progress(update));
                        },
                    ),
                    OperationKind::Decrypt => decrypt_file_with_progress(
                        &worker_input,
                        &passphrase,
                        &worker_cancel,
                        |update| {
                            let _ = progress_tx.send(WorkerMessage::Progress(update));
                        },
                    ),
                };
                drop(passphrase);
                let _ = tx.send(WorkerMessage::Finished(result));
            })
            .ok();

        let progress = ProgressSnapshot {
            stage: OperationStage::DerivingKey,
            bytes_processed: 0,
            total_bytes: file_size,
        };

        self.screen = Screen::Processing(ProcessingState {
            kind,
            input_path,
            progress,
            cancel_flag,
            cancel_requested: false,
            tick: 0,
            worker_rx: rx,
            join_handle,
        });
    }

    fn handle_processing_key(&mut self, key: KeyEvent) -> LoopControl {
        if key.code == KeyCode::Esc
            && let Screen::Processing(proc_state) = &mut self.screen
        {
            proc_state.cancel_flag.store(true, Ordering::Release);
            proc_state.cancel_requested = true;
        }
        LoopControl::Continue
    }

    fn handle_completed_key(&mut self, key: KeyEvent) -> LoopControl {
        if matches!(key.code, KeyCode::Enter | KeyCode::Char(' ')) {
            self.dismiss_completion();
        }
        LoopControl::Continue
    }

    fn dismiss_completion(&mut self) {
        self.screen = Screen::Browse;
        self.status_banner = None;
        self.reload_directory();
    }

    fn handle_error_key(&mut self, key: KeyEvent) -> LoopControl {
        match key.code {
            KeyCode::Enter => {
                let retry = match &self.screen {
                    Screen::ErrorModal(err) => err.retry.clone(),
                    _ => None,
                };
                if let Some(ctx) = retry {
                    self.screen = Screen::EnterPassphrase(match ctx.kind {
                        OperationKind::Encrypt => PassphrasePromptState::new_encrypt(
                            ctx.input_path,
                            ctx.file_size,
                            ctx.dir_file_count,
                            ctx.output_preview
                                .unwrap_or_else(|| PathBuf::from("output.mlk")),
                        ),
                        OperationKind::Decrypt => {
                            let header = ctx
                                .header_info
                                .unwrap_or_else(|| HeaderInfo::new_v1_passphrase([0; 16], [0; 16]));
                            PassphrasePromptState::new_decrypt(
                                ctx.input_path,
                                ctx.file_size,
                                header,
                            )
                        }
                    });
                } else {
                    self.dismiss_error_to_browse();
                }
            }
            KeyCode::Esc | KeyCode::Char(' ') => self.dismiss_error_to_browse(),
            _ => {}
        }
        LoopControl::Continue
    }

    fn dismiss_error_to_browse(&mut self) {
        self.screen = Screen::Browse;
        self.reload_directory();
    }

    fn handle_inspect_detail_key(&mut self, key: KeyEvent) -> LoopControl {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                self.screen = Screen::Browse;
                self.status_banner = None;
                self.refresh_preview_for_selection();
            }
            KeyCode::Char('d') => {
                if let Screen::InspectDetail(detail) = &self.screen
                    && detail.header.auth_mode == AuthMode::Passphrase
                {
                    let path = detail.file_path.clone();
                    let header = detail.header.clone();
                    let size_bytes = fs::metadata(&path).map_or(0, |m| m.len());
                    self.mode = Mode::Decrypt;
                    self.status_banner = None;
                    self.screen = Screen::EnterPassphrase(PassphrasePromptState::new_decrypt(
                        path, size_bytes, header,
                    ));
                }
            }
            _ => {}
        }
        LoopControl::Continue
    }
}

/// Origin of a path selection on the Browse screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectionOrigin {
    /// Highlighted and activated from the directory list.
    FilePicker,
    /// Typed into the manual path field.
    ManualInput,
}

fn build_retry_context(kind: OperationKind, input_path: &Path) -> Option<RetryContext> {
    let meta = fs::metadata(input_path).ok()?;
    match kind {
        OperationKind::Encrypt => {
            let (file_size, dir_file_count) = if meta.is_dir() {
                let scan = scan_directory(input_path).ok()?;
                (scan.total_bytes, Some(scan.file_count))
            } else {
                (meta.len(), None)
            };
            Some(RetryContext {
                kind,
                input_path: input_path.to_path_buf(),
                file_size,
                dir_file_count,
                output_preview: Some(resolve_lock_output_path(input_path).ok()?),
                header_info: None,
            })
        }
        OperationKind::Decrypt => Some(RetryContext {
            kind,
            input_path: input_path.to_path_buf(),
            file_size: meta.len(),
            dir_file_count: None,
            output_preview: None,
            header_info: Some(inspect_file(input_path).ok()?),
        }),
    }
}

fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

fn load_directory_entries(dir: &Path, mode: Mode) -> Vec<DirEntryItem> {
    let mut items = Vec::new();
    if let Some(parent) = dir.parent() {
        items.push(DirEntryItem {
            name: "..".to_owned(),
            path: parent.to_path_buf(),
            kind: EntryKind::ParentDir,
            size_bytes: 0,
            is_mlk: false,
        });
    }

    let Ok(read_dir) = fs::read_dir(dir) else {
        return items;
    };

    let mlk_only = matches!(mode, Mode::Decrypt | Mode::Inspect);
    let mut children = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let kind = if meta.is_dir() {
            EntryKind::Directory
        } else if meta.is_file() {
            EntryKind::File
        } else {
            continue;
        };
        let is_mlk = kind == EntryKind::File
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("mlk"));
        if mlk_only && kind == EntryKind::File && !is_mlk {
            continue;
        }
        children.push(DirEntryItem {
            name,
            path,
            kind,
            size_bytes: if kind == EntryKind::File {
                meta.len()
            } else {
                0
            },
            is_mlk,
        });
    }

    children.sort_by(|a, b| match (a.kind, b.kind) {
        (EntryKind::Directory, EntryKind::File) => CmpOrdering::Less,
        (EntryKind::File, EntryKind::Directory) => CmpOrdering::Greater,
        _ => a
            .name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name)),
    });

    items.extend(children);
    items
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "malaka-tui-state-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl_key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::CONTROL)
    }

    #[test]
    fn mode_tabs_cycle_with_tab_and_arrows() {
        let dir = temp_dir("tabs");
        let mut state = AppState::new(dir.clone());
        assert_eq!(state.mode, Mode::Encrypt);

        state.handle_key(key(KeyCode::Tab));
        assert_eq!(state.mode, Mode::Decrypt);

        state.handle_key(key(KeyCode::Right));
        assert_eq!(state.mode, Mode::Inspect);

        state.handle_key(key(KeyCode::Tab));
        assert_eq!(state.mode, Mode::Encrypt);

        state.handle_key(key(KeyCode::Left));
        assert_eq!(state.mode, Mode::Inspect);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selecting_mlk_in_decrypt_sets_key_type_badge_or_r2_notice() {
        let dir = temp_dir("badges");

        let pass_mlk = dir.join("pass.mlk");
        let pass_hdr = HeaderInfo::new_v1_passphrase([1; 16], [2; 16]);
        fs::write(&pass_mlk, pass_hdr.to_bytes()).expect("write pass mlk");

        let fido_mlk = dir.join("fido.mlk");
        let fido_hdr =
            HeaderInfo::with_params(AuthMode::Fido2, 65_536, 3, 4, 65_536, [3; 16], [4; 16])
                .expect("fido header");
        fs::write(&fido_mlk, fido_hdr.to_bytes()).expect("write fido mlk");

        let pin_mlk = dir.join("pin.mlk");
        let pin_hdr =
            HeaderInfo::with_params(AuthMode::Pin, 65_536, 3, 4, 65_536, [5; 16], [6; 16])
                .expect("pin header");
        fs::write(&pin_mlk, pin_hdr.to_bytes()).expect("write pin mlk");

        let mut state = AppState::new(dir.clone());
        state.set_mode(Mode::Decrypt);

        // Selecting Passphrase .mlk opens EnterPassphrase with Passphrase HeaderInfo badge.
        state.open_or_select_path(&pass_mlk, SelectionOrigin::FilePicker);
        match &state.screen {
            Screen::EnterPassphrase(prompt) => {
                assert_eq!(
                    prompt.header_info.as_ref().map(|h| h.auth_mode),
                    Some(AuthMode::Passphrase)
                );
            }
            other => panic!("expected EnterPassphrase, got {other:?}"),
        }

        // Esc returns cleanly and clears prompt.
        state.handle_key(key(KeyCode::Esc));
        assert!(matches!(state.screen, Screen::Browse));

        // Selecting FIDO2 .mlk displays InspectDetail badge + Release 2 unsupported banner.
        state.open_or_select_path(&fido_mlk, SelectionOrigin::FilePicker);
        match &state.screen {
            Screen::InspectDetail(detail) => {
                assert_eq!(detail.header.auth_mode, AuthMode::Fido2);
            }
            other => panic!("expected InspectDetail for Fido2, got {other:?}"),
        }
        assert!(
            state
                .status_banner
                .as_ref()
                .is_some_and(|b| b.text.contains("FIDO2 USB") && b.text.contains("Release 2"))
        );

        state.handle_key(key(KeyCode::Esc));
        state.open_or_select_path(&pin_mlk, SelectionOrigin::FilePicker);
        match &state.screen {
            Screen::InspectDetail(detail) => {
                assert_eq!(detail.header.auth_mode, AuthMode::Pin);
            }
            other => panic!("expected InspectDetail for Pin, got {other:?}"),
        }
        assert!(
            state
                .status_banner
                .as_ref()
                .is_some_and(|b| b.text.contains("PIN") && b.text.contains("Release 2"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn passphrase_entry_updates_zxcvbn_toggles_mask_and_guards_mismatch() {
        let dir = temp_dir("passphrase");
        let sample = dir.join("notes.txt");
        fs::write(&sample, b"hello").expect("write sample");

        let mut state = AppState::new(dir.clone());
        state.open_or_select_path(&sample, SelectionOrigin::FilePicker);
        assert!(matches!(state.screen, Screen::EnterPassphrase(_)));

        // Ctrl+R toggles mask anywhere.
        state.handle_key(ctrl_key(KeyCode::Char('r')));
        if let Screen::EnterPassphrase(p) = &state.screen {
            assert_eq!(p.mask, MaskMode::Visible);
        }

        // Typing updates zxcvbn score live.
        for ch in "correct-horse-battery-staple-99!".chars() {
            state.handle_key(key(KeyCode::Char(ch)));
        }
        if let Screen::EnterPassphrase(p) = &state.screen {
            assert!(p.strength.score >= 3, "expected strong score");
            assert_eq!(p.active_field, PassphraseField::Primary);
        }

        // Enter on filled primary with empty confirm advances to Confirm.
        state.handle_key(key(KeyCode::Enter));
        if let Screen::EnterPassphrase(p) = &state.screen {
            assert_eq!(p.active_field, PassphraseField::Confirm);
        }

        // Mismatched confirm shows inline error instead of starting worker.
        state.handle_key(key(KeyCode::Char('x')));
        state.handle_key(key(KeyCode::Enter));
        match &state.screen {
            Screen::EnterPassphrase(p) => {
                assert_eq!(p.inline_error.as_deref(), Some("Passphrases do not match."));
            }
            other => panic!("expected EnterPassphrase error, got {other:?}"),
        }

        // Tab to MaskToggle and Space toggles mask back to Masked.
        state.handle_key(key(KeyCode::Tab));
        if let Screen::EnterPassphrase(p) = &state.screen {
            assert_eq!(p.active_field, PassphraseField::MaskToggle);
        }
        state.handle_key(key(KeyCode::Char(' ')));
        if let Screen::EnterPassphrase(p) = &state.screen {
            assert_eq!(p.mask, MaskMode::Masked);
        }

        // Debug redacts secrets.
        let dbg = format!("{:?}", state.screen);
        assert!(!dbg.contains("correct-horse"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_path_accepts_directory_in_encrypt_mode_and_rejects_in_decrypt_mode() {
        let dir = temp_dir("manual_dir");
        let sub = dir.join("folder");
        fs::create_dir_all(&sub).expect("create sub");
        fs::write(sub.join("a.txt"), b"hello").expect("write a.txt");
        fs::write(sub.join("b.txt"), b"world!").expect("write b.txt");

        let mut state = AppState::new(dir.clone());
        state.open_or_select_path(&sub, SelectionOrigin::ManualInput);
        match &state.screen {
            Screen::EnterPassphrase(prompt) => {
                assert_eq!(prompt.kind, OperationKind::Encrypt);
                assert_eq!(prompt.input_path, sub);
                assert_eq!(prompt.dir_file_count, Some(2));
                assert_eq!(prompt.file_size, 11);
            }
            other => panic!("expected EnterPassphrase for folder in Encrypt mode, got {other:?}"),
        }

        // Return to Browse, switch to Decrypt mode -> directory is rejected.
        state.handle_key(key(KeyCode::Esc));
        state.set_mode(Mode::Decrypt);
        state.open_or_select_path(&sub, SelectionOrigin::ManualInput);
        assert!(matches!(state.screen, Screen::Browse));
        assert!(
            state
                .status_banner
                .as_ref()
                .is_some_and(|b| b.text.contains("Folders cannot be decrypted"))
        );

        // Missing path fails cleanly with error banner.
        state.set_mode(Mode::Encrypt);
        let missing = dir.join("does_not_exist");
        state.open_or_select_path(&missing, SelectionOrigin::ManualInput);
        assert!(matches!(state.screen, Screen::Browse));
        assert!(
            state
                .status_banner
                .as_ref()
                .is_some_and(|b| b.text.contains("Cannot access"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn space_locks_highlighted_directory_while_enter_navigates_into_it() {
        let dir = temp_dir("space_dir");
        let sub = dir.join("my_docs");
        fs::create_dir_all(&sub).expect("create sub");
        fs::write(sub.join("note.txt"), b"secret notes").expect("write note.txt");

        let mut state = AppState::new(dir.clone());
        let dir_idx = state
            .entries
            .iter()
            .position(|entry| entry.name == "my_docs" && entry.kind == EntryKind::Directory)
            .expect("my_docs should appear in entries");
        state.selected_index = dir_idx;

        // Space selects the directory for encryption.
        state.handle_key(key(KeyCode::Char(' ')));
        match &state.screen {
            Screen::EnterPassphrase(prompt) => {
                assert_eq!(prompt.kind, OperationKind::Encrypt);
                assert_eq!(prompt.dir_file_count, Some(1));
                assert_eq!(prompt.file_size, 12);
            }
            other => panic!("expected EnterPassphrase on Space, got {other:?}"),
        }

        // Esc returns to Browse; Enter navigates into the directory as before.
        state.handle_key(key(KeyCode::Esc));
        state.selected_index = dir_idx;
        state.handle_key(key(KeyCode::Enter));
        assert!(matches!(state.screen, Screen::Browse));
        assert_eq!(
            state.current_dir,
            fs::canonicalize(&sub).unwrap_or_else(|_| sub.clone())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn completion_dialog_requires_ok_enter_or_click() {
        let dir = temp_dir("completion");
        let file = dir.join("doc.txt");
        File::create(&file).expect("create doc");

        let mut state = AppState::new(dir.clone());
        state.screen = Screen::Completed(CompletionState {
            kind: OperationKind::Encrypt,
            input_path: file.clone(),
            output_path: dir.join("doc.mlk"),
            ok_button_area: Some(Rect::new(10, 10, 12, 3)),
        });

        // Esc does not dismiss mandatory OK dialog.
        state.handle_key(key(KeyCode::Esc));
        assert!(matches!(state.screen, Screen::Completed(_)));

        // Enter dismisses and returns to Browse.
        state.handle_key(key(KeyCode::Enter));
        assert!(matches!(state.screen, Screen::Browse));

        // Mouse click on OK button also dismisses.
        state.screen = Screen::Completed(CompletionState {
            kind: OperationKind::Decrypt,
            input_path: dir.join("doc.mlk"),
            output_path: file,
            ok_button_area: Some(Rect::new(10, 10, 12, 3)),
        });
        state.handle_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 12,
            row: 11,
            modifiers: KeyModifiers::NONE,
        });
        assert!(matches!(state.screen, Screen::Browse));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypt_mode_lists_only_directories_and_mlk_files() {
        let dir = temp_dir("decrypt_filter");
        fs::create_dir_all(dir.join("sub_vault")).expect("create subdir");
        File::create(dir.join("notes.txt")).expect("create notes.txt");
        File::create(dir.join("photo.png")).expect("create photo.png");
        File::create(dir.join("secret.mlk")).expect("create secret.mlk");
        File::create(dir.join("ARCHIVE.MLK")).expect("create ARCHIVE.MLK");

        let mut state = AppState::new(dir.clone());
        let encrypt_names: Vec<&str> = state.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(encrypt_names.contains(&"notes.txt"));
        assert!(encrypt_names.contains(&"photo.png"));
        assert!(encrypt_names.contains(&"secret.mlk"));
        assert!(encrypt_names.contains(&"sub_vault"));

        state.set_mode(Mode::Decrypt);
        let decrypt_names: Vec<&str> = state.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(decrypt_names.contains(&".."));
        assert!(decrypt_names.contains(&"sub_vault"));
        assert!(decrypt_names.contains(&"secret.mlk"));
        assert!(decrypt_names.contains(&"ARCHIVE.MLK"));
        assert!(!decrypt_names.contains(&"notes.txt"));
        assert!(!decrypt_names.contains(&"photo.png"));

        state.set_mode(Mode::Encrypt);
        let restored_names: Vec<&str> = state.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(restored_names.contains(&"notes.txt"));
        assert!(restored_names.contains(&"photo.png"));

        let _ = fs::remove_dir_all(&dir);
    }
}
