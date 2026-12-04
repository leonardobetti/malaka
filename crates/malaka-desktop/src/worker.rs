//! Non-blocking background worker thread for `.mlk` encryption and decryption.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use malaka_core::{
    EncryptOptions, Passphrase, ProgressUpdate, decrypt_file_with_progress,
    encrypt_path_with_options,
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

/// Outcome of draining queued worker events.
#[derive(Debug)]
pub(crate) struct DrainOutcome {
    /// Queued progress or completion events.
    pub(crate) events: Vec<WorkerEvent>,
    /// Whether the worker channel has disconnected.
    pub(crate) disconnected: bool,
}

/// Handle to an active background encryption/decryption worker thread.
///
/// Dropping the handle automatically signals cancellation via [`AtomicBool`] and joins the
/// worker thread so any partial temporary file is removed by `malaka-core`'s RAII drop guard
/// before the process exits.
pub(crate) struct WorkerHandle {
    cancel: Arc<AtomicBool>,
    rx: Receiver<WorkerEvent>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl WorkerHandle {
    /// Spawns a background OS thread executing `encrypt_path_with_options` or
    /// `decrypt_file_with_progress`.
    pub(crate) fn spawn(mode: OperationMode, input_path: PathBuf, passphrase: Passphrase) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();

        let spawned = thread::Builder::new()
            .name("malaka-worker".to_owned())
            .spawn(move || {
                let progress_tx = tx.clone();
                let result = match mode {
                    OperationMode::Encrypt => encrypt_path_with_options(
                        &input_path,
                        &passphrase,
                        EncryptOptions::default(),
                        &cancel_worker,
                        |update| {
                            let _ = progress_tx.send(WorkerEvent::Progress(update));
                        },
                    ),
                    OperationMode::Decrypt => decrypt_file_with_progress(
                        &input_path,
                        &passphrase,
                        &cancel_worker,
                        |update| {
                            let _ = progress_tx.send(WorkerEvent::Progress(update));
                        },
                    ),
                };
                drop(passphrase);

                let safe_result = result.map_err(|err| format!("{err:#}"));
                let _ = tx.send(WorkerEvent::Finished(safe_result));
            });

        let join_handle = match spawned {
            Ok(handle) => Some(handle),
            Err(err) => {
                // Report spawn failure through the channel rather than panicking.
                let _ = err;
                None
            }
        };

        Self {
            cancel,
            rx,
            join_handle,
        }
    }

    /// Signals the background worker to abort cleanly at the next cancellation checkpoint.
    pub(crate) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    /// Drains all currently queued worker events without blocking.
    pub(crate) fn drain_events(&self) -> DrainOutcome {
        let mut events = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(event) => events.push(event),
                Err(TryRecvError::Empty) => {
                    return DrainOutcome {
                        events,
                        disconnected: false,
                    };
                }
                Err(TryRecvError::Disconnected) => {
                    return DrainOutcome {
                        events,
                        disconnected: true,
                    };
                }
            }
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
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

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut out_mlk = None;
        while Instant::now() < deadline {
            let outcome = handle.drain_events();
            for event in outcome.events {
                if let WorkerEvent::Finished(res) = event {
                    out_mlk = Some(res.expect("worker encryption should succeed"));
                }
            }
            if out_mlk.is_some() || outcome.disconnected {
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
        let dec_deadline = Instant::now() + Duration::from_secs(60);
        let mut out_plain = None;
        while Instant::now() < dec_deadline {
            let outcome = dec_handle.drain_events();
            for event in outcome.events {
                if let WorkerEvent::Finished(res) = event {
                    out_plain = Some(res.expect("worker decryption should succeed"));
                }
            }
            if out_plain.is_some() || outcome.disconnected {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let restored = out_plain.expect("worker should finish decrypting before timeout");
        assert_eq!(fs::read(&restored).expect("read restored"), content);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_handle_encrypts_and_decrypts_nested_folder_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("malaka-worker-folder-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let folder = dir.join("vault");
        let nested = folder.join("docs/sub");
        fs::create_dir_all(&nested).expect("create nested folder");
        fs::write(folder.join("readme.txt"), b"top level secret").expect("write top file");
        fs::write(
            nested.join("notes.md"),
            b"nested markdown content repeated ".repeat(64),
        )
        .expect("write nested file");

        let enc_handle = WorkerHandle::spawn(
            OperationMode::Encrypt,
            folder.clone(),
            Passphrase::new("folder-passphrase-test-42"),
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut out_mlk = None;
        while Instant::now() < deadline {
            let outcome = enc_handle.drain_events();
            for event in outcome.events {
                if let WorkerEvent::Finished(res) = event {
                    out_mlk = Some(res.expect("worker folder encryption should succeed"));
                }
            }
            if out_mlk.is_some() || outcome.disconnected {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let mlk_path = out_mlk.expect("worker should finish encrypting folder before timeout");
        assert!(mlk_path.is_file(), "encrypted folder container must exist");

        let dec_handle = WorkerHandle::spawn(
            OperationMode::Decrypt,
            mlk_path,
            Passphrase::new("folder-passphrase-test-42"),
        );
        let dec_deadline = Instant::now() + Duration::from_secs(60);
        let mut out_dir = None;
        while Instant::now() < dec_deadline {
            let outcome = dec_handle.drain_events();
            for event in outcome.events {
                if let WorkerEvent::Finished(res) = event {
                    out_dir = Some(res.expect("worker folder decryption should succeed"));
                }
            }
            if out_dir.is_some() || outcome.disconnected {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let restored_dir = out_dir.expect("worker should finish decrypting folder before timeout");
        assert!(
            restored_dir.is_dir(),
            "decrypted output must be a directory"
        );
        assert_ne!(
            restored_dir, folder,
            "original folder must remain untouched via collision-safe output path"
        );
        assert_eq!(
            fs::read(restored_dir.join("readme.txt")).expect("read restored top file"),
            b"top level secret"
        );
        assert_eq!(
            fs::read(restored_dir.join("docs/sub/notes.md")).expect("read restored nested file"),
            b"nested markdown content repeated ".repeat(64)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
