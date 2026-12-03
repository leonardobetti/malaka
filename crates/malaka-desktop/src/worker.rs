//! Non-blocking background worker thread for `.mlk` encryption and decryption.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use malaka_core::{
    Passphrase, ProgressUpdate, decrypt_file_with_progress, encrypt_file_with_progress,
};

use crate::state::OperationMode;

/// Events emitted from the background worker thread to the GPUI polling task.
#[derive(Debug)]
pub(crate) enum WorkerEvent {
    /// Incremental stage and byte progress update.
    Progress(ProgressUpdate),
    /// Terminal operation result (`Ok(output_path)` or `Err(safe_error_message)`).
    Finished(Result<PathBuf, String>),
}

/// Handle to an active background encryption/decryption worker thread.
///
/// Dropping the handle automatically signals cancellation via [`AtomicBool`] so
/// any partial temporary file is removed by `malaka-core`'s RAII drop guard.
pub(crate) struct WorkerHandle {
    cancel: Arc<AtomicBool>,
    rx: Receiver<WorkerEvent>,
}

impl WorkerHandle {
    /// Spawns a background OS thread executing `encrypt_file_with_progress` or
    /// `decrypt_file_with_progress`.
    pub(crate) fn spawn(mode: OperationMode, input_path: PathBuf, passphrase: Passphrase) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            let progress_tx = tx.clone();
            let result = match mode {
                OperationMode::Encrypt => {
                    encrypt_file_with_progress(&input_path, &passphrase, &cancel_worker, |update| {
                        let _ = progress_tx.send(WorkerEvent::Progress(update));
                    })
                }
                OperationMode::Decrypt => {
                    decrypt_file_with_progress(&input_path, &passphrase, &cancel_worker, |update| {
                        let _ = progress_tx.send(WorkerEvent::Progress(update));
                    })
                }
            };
            drop(passphrase);

            let safe_result = result.map_err(|err| err.to_string());
            let _ = tx.send(WorkerEvent::Finished(safe_result));
        });

        Self { cancel, rx }
    }

    /// Signals the background worker to abort cleanly at the next cancellation checkpoint.
    pub(crate) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    /// Drains all currently queued worker events without blocking.
    pub(crate) fn drain_events(&self) -> (Vec<WorkerEvent>, bool) {
        let mut events = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(event) => events.push(event),
                Err(TryRecvError::Empty) => return (events, false),
                Err(TryRecvError::Disconnected) => return (events, true),
            }
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

impl fmt::Debug for WorkerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerHandle")
            .field("cancelled", &self.cancel.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn worker_handle_encrypts_decrypts_and_redacts_debug() {
        let dir = std::env::temp_dir().join(format!("malaka-worker-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");

        let plain = dir.join("payload.txt");
        let content = b"worker thread round-trip bytes";
        fs::write(&plain, content).expect("write payload");

        let handle = WorkerHandle::spawn(
            OperationMode::Encrypt,
            plain,
            Passphrase::new("worker-passphrase-test-99"),
        );
        let dbg = format!("{handle:?}");
        assert!(
            !dbg.contains("worker-passphrase"),
            "WorkerHandle Debug must never leak passphrases"
        );

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut out_mlk = None;
        while Instant::now() < deadline {
            let (events, disconnected) = handle.drain_events();
            for event in events {
                if let WorkerEvent::Finished(res) = event {
                    out_mlk = Some(res.expect("worker encryption should succeed"));
                }
            }
            if out_mlk.is_some() || disconnected {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let mlk_path = out_mlk.expect("worker should finish encrypting before timeout");
        assert!(mlk_path.exists(), "encrypted output must exist");

        let dec_handle = WorkerHandle::spawn(
            OperationMode::Decrypt,
            mlk_path,
            Passphrase::new("worker-passphrase-test-99"),
        );
        let dec_deadline = Instant::now() + Duration::from_secs(15);
        let mut out_plain = None;
        while Instant::now() < dec_deadline {
            let (events, disconnected) = dec_handle.drain_events();
            for event in events {
                if let WorkerEvent::Finished(res) = event {
                    out_plain = Some(res.expect("worker decryption should succeed"));
                }
            }
            if out_plain.is_some() || disconnected {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let restored = out_plain.expect("worker should finish decrypting before timeout");
        assert_eq!(fs::read(&restored).expect("read restored"), content);

        let _ = fs::remove_dir_all(&dir);
    }
}
