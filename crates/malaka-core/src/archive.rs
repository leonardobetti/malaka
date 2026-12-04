//! Directory scanning, smart compression policy, and safe streaming tar packing/extraction.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

use flate2::Compression;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::MalakaError;
use crate::format::CompressionId;
use crate::naming::{MAX_FILE_SIZE, validate_decrypted_basename};
use crate::stream::{OperationStage, ProgressUpdate};

/// Maximum number of entries (files + directories) allowed in a directory archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 100_000;

/// Maximum permitted total extracted/decompressed payload size (`1 GiB`).
pub const MAX_EXTRACTED_SIZE: u64 = MAX_FILE_SIZE;

/// Copy buffer size for streaming file/archive I/O (`64 KiB`).
const IO_COPY_BUF_SIZE: usize = 65_536;

/// File extensions that are already compressed and should skip DEFLATE under [`CompressionPolicy::Auto`].
const ALREADY_COMPRESSED_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "mp4", "mkv", "mov", "webm",
    "mp3", "aac", "ogg", "opus", "flac", "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar",
    "pdf", "docx", "xlsx", "pptx", "apk", "jar", "mlk",
];

/// Compression strategy selected when encrypting `.mlk` v2 containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CompressionPolicy {
    /// Skips compression for already-compressed single files; uses DEFLATE level 6 for
    /// compressible single files and all directories.
    #[default]
    Auto,
    /// Always compresses with DEFLATE level 6.
    Balanced,
    /// Always compresses with DEFLATE level 9 (maximum compression).
    Max,
    /// Disables compression (`CompressionId::None`).
    None,
}

/// Options controlling `.mlk` v2 encryption behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct EncryptOptions {
    /// Compression policy applied to the plaintext payload before encryption.
    pub compression: CompressionPolicy,
}

impl EncryptOptions {
    /// Creates encryption options with the specified [`CompressionPolicy`].
    #[must_use]
    pub const fn new(compression: CompressionPolicy) -> Self {
        Self { compression }
    }

    /// Returns a copy of these options with an updated [`CompressionPolicy`].
    #[must_use]
    pub const fn with_compression(mut self, compression: CompressionPolicy) -> Self {
        self.compression = compression;
        self
    }
}

/// Validated recursive summary of a directory prior to archiving and encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectoryScan {
    /// Parent directory where sibling temp and output `.mlk` files are created.
    pub parent_dir: PathBuf,
    /// Validated UTF-8 basename of the root directory.
    pub dir_name: String,
    /// Total number of regular files discovered recursively.
    pub file_count: usize,
    /// Total plaintext byte count across all regular files.
    pub total_bytes: u64,
}

/// Returns `true` if `name` has an extension known to be already compressed (case-insensitive).
#[must_use]
pub fn is_already_compressed_extension(name: &str) -> bool {
    let Some(ext) = Path::new(name).extension().and_then(|os| os.to_str()) else {
        return false;
    };
    ALREADY_COMPRESSED_EXTENSIONS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

/// Resolves the wire [`CompressionId`] and `flate2` compression level for a given policy and input.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "public API distinguishes directory vs single-file compression policy via a single flag"
)]
#[must_use]
pub fn resolve_compression(
    policy: CompressionPolicy,
    is_directory: bool,
    file_name: &str,
) -> (CompressionId, Compression) {
    match policy {
        CompressionPolicy::None => (CompressionId::None, Compression::none()),
        CompressionPolicy::Balanced => (CompressionId::Deflate, Compression::new(6)),
        CompressionPolicy::Max => (CompressionId::Deflate, Compression::new(9)),
        CompressionPolicy::Auto => {
            if !is_directory && is_already_compressed_extension(file_name) {
                (CompressionId::None, Compression::none())
            } else {
                (CompressionId::Deflate, Compression::new(6))
            }
        }
    }
}

/// Recursively scans and validates a directory for `.mlk` v2 encryption.
///
/// Rejects symbolic links, non-regular/non-directory special files (e.g. FIFOs, sockets, device
/// nodes), invalid basenames, directories exceeding [`MAX_FILE_SIZE`] total bytes, and directories
/// exceeding [`MAX_ARCHIVE_ENTRIES`] entries.
///
/// # Errors
///
/// Returns [`MalakaError::SymlinkNotSupported`], [`MalakaError::NotARegularFile`],
/// [`MalakaError::InvalidFilename`], [`MalakaError::FileTooLarge`],
/// [`MalakaError::TooManyEntries`], [`MalakaError::InvalidArchive`], or [`MalakaError::Io`].
pub fn scan_directory(path: &Path) -> Result<DirectoryScan, MalakaError> {
    let never_cancel = AtomicBool::new(false);
    scan_directory_with_cancel(path, &never_cancel)
}

pub(crate) fn scan_directory_with_cancel(
    path: &Path,
    cancel: &AtomicBool,
) -> Result<DirectoryScan, MalakaError> {
    check_cancelled(cancel)?;
    let root_meta = fs::symlink_metadata(path)?;
    if root_meta.file_type().is_symlink() {
        return Err(MalakaError::SymlinkNotSupported);
    }
    if !root_meta.is_dir() {
        return Err(MalakaError::InvalidArchive {
            reason: "input path is not a directory",
        });
    }

    let dir_name = path
        .file_name()
        .and_then(|os| os.to_str())
        .filter(|name| !name.is_empty())
        .ok_or(MalakaError::InvalidFilename {
            reason: "input directory has no valid UTF-8 name",
        })?
        .to_owned();
    let _ = validate_decrypted_basename(&dir_name)?;

    let parent_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };

    let mut stack = vec![path.to_path_buf()];
    let mut entry_count = 0_usize;
    let mut file_count = 0_usize;
    let mut total_bytes = 0_u64;

    while let Some(dir) = stack.pop() {
        check_cancelled(cancel)?;
        let entries = read_sorted_dir_entries(&dir)?;
        for (name, entry_path) in entries {
            check_cancelled(cancel)?;
            let _ = validate_decrypted_basename(&name)?;

            let meta = fs::symlink_metadata(&entry_path)?;
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                return Err(MalakaError::SymlinkNotSupported);
            }

            entry_count = entry_count
                .checked_add(1)
                .ok_or(MalakaError::TooManyEntries {
                    count: usize::MAX,
                    max: MAX_ARCHIVE_ENTRIES,
                })?;
            if entry_count > MAX_ARCHIVE_ENTRIES {
                return Err(MalakaError::TooManyEntries {
                    count: entry_count,
                    max: MAX_ARCHIVE_ENTRIES,
                });
            }

            if file_type.is_dir() {
                stack.push(entry_path);
            } else if file_type.is_file() {
                file_count = file_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(meta.len());
                if total_bytes > MAX_FILE_SIZE {
                    return Err(MalakaError::FileTooLarge {
                        size: total_bytes,
                        max: MAX_FILE_SIZE,
                    });
                }
            } else {
                return Err(MalakaError::NotARegularFile);
            }
        }
    }

    Ok(DirectoryScan {
        parent_dir,
        dir_name,
        file_count,
        total_bytes,
    })
}

/// Streams `root_dir` into a POSIX tar archive written directly to `writer` with zero temp files.
pub(crate) fn pack_directory_tar<W, F>(
    root_dir: &Path,
    writer: W,
    total_bytes: u64,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<W, MalakaError>
where
    W: Write,
    F: FnMut(ProgressUpdate),
{
    let mut builder = tar::Builder::new(writer);
    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
    let mut entry_count = 0_usize;
    let mut bytes_processed = 0_u64;

    while let Some((dir_path, rel_prefix)) = stack.pop() {
        check_cancelled(cancel)?;
        let entries = read_sorted_dir_entries(&dir_path)?;

        // Push subdirectories in reverse so popping visits them in sorted order.
        let mut subdirs = Vec::new();

        for (name, entry_path) in entries {
            check_cancelled(cancel)?;
            let _ = validate_decrypted_basename(&name)?;

            let meta = fs::symlink_metadata(&entry_path)?;
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                return Err(MalakaError::SymlinkNotSupported);
            }

            entry_count = entry_count
                .checked_add(1)
                .ok_or(MalakaError::TooManyEntries {
                    count: usize::MAX,
                    max: MAX_ARCHIVE_ENTRIES,
                })?;
            if entry_count > MAX_ARCHIVE_ENTRIES {
                return Err(MalakaError::TooManyEntries {
                    count: entry_count,
                    max: MAX_ARCHIVE_ENTRIES,
                });
            }

            let rel_path = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };

            if file_type.is_dir() {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(sanitized_mode(&meta, 0o755));
                header.set_mtime(metadata_mtime(&meta));
                header.set_uid(0);
                header.set_gid(0);
                header.set_cksum();

                builder
                    .append_data(&mut header, &rel_path, io::empty())
                    .map_err(unwrap_malaka_io_error)?;
                subdirs.push((entry_path, rel_path));
            } else if file_type.is_file() {
                let file = File::open(&entry_path)?;
                let handle_meta = file.metadata()?;
                if !handle_meta.is_file() {
                    return Err(MalakaError::NotARegularFile);
                }
                let file_len = handle_meta.len();
                let next_total = bytes_processed.saturating_add(file_len);
                if next_total > MAX_FILE_SIZE {
                    return Err(MalakaError::FileTooLarge {
                        size: next_total,
                        max: MAX_FILE_SIZE,
                    });
                }

                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(file_len);
                header.set_mode(sanitized_mode(&handle_meta, 0o644));
                header.set_mtime(metadata_mtime(&handle_meta));
                header.set_uid(0);
                header.set_gid(0);
                header.set_cksum();

                let mut progress_reader = FilePackReader {
                    inner: file.take(file_len),
                    bytes_processed: &mut bytes_processed,
                    total_bytes,
                    cancel,
                    on_progress: &mut *on_progress,
                };

                builder
                    .append_data(&mut header, &rel_path, &mut progress_reader)
                    .map_err(unwrap_malaka_io_error)?;
            } else {
                return Err(MalakaError::NotARegularFile);
            }
        }

        for subdir in subdirs.into_iter().rev() {
            stack.push(subdir);
        }
    }

    if total_bytes == 0 {
        on_progress(ProgressUpdate {
            stage: OperationStage::Encrypting,
            bytes_processed: 0,
            total_bytes: 0,
        });
    }

    builder.into_inner().map_err(unwrap_malaka_io_error)
}

/// Safely extracts a tar stream from `reader` into a fresh sibling temp directory.
///
/// The caller MUST finish authenticating/draining the underlying encrypted stream BEFORE calling
/// [`TempDirGuard::commit`] so tampered trailing chunks never leave committed output on disk.
pub(crate) fn extract_directory_archive<R: Read>(
    reader: R,
    parent_dir: &Path,
    cancel: &AtomicBool,
) -> Result<TempDirGuard, MalakaError> {
    let guard = TempDirGuard::create_sibling(parent_dir)?;
    let mut archive = tar::Archive::new(reader);
    let entries = archive.entries().map_err(unwrap_malaka_io_error)?;

    let mut entry_count = 0_usize;
    let mut extracted_bytes = 0_u64;
    let mut copy_buf = Zeroizing::new(vec![0_u8; IO_COPY_BUF_SIZE]);

    for entry_result in entries {
        check_cancelled(cancel)?;
        let mut entry = entry_result.map_err(unwrap_malaka_io_error)?;

        entry_count = entry_count
            .checked_add(1)
            .ok_or(MalakaError::TooManyEntries {
                count: usize::MAX,
                max: MAX_ARCHIVE_ENTRIES,
            })?;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(MalakaError::TooManyEntries {
                count: entry_count,
                max: MAX_ARCHIVE_ENTRIES,
            });
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() {
            return Err(MalakaError::SymlinkNotSupported);
        }
        if !matches!(
            entry_type,
            tar::EntryType::Regular | tar::EntryType::Directory
        ) {
            return Err(MalakaError::InvalidArchive {
                reason: "unsupported tar entry type",
            });
        }

        let raw_path = entry.path().map_err(unwrap_malaka_io_error)?;
        let safe_rel_path = validate_archive_entry_path(&raw_path)?;
        let dest_path = guard.path().join(&safe_rel_path);

        if matches!(entry_type, tar::EntryType::Directory) {
            fs::create_dir_all(&dest_path)?;
        } else {
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
            }

            let mut out_file = open_exclusive_extracted_file(&dest_path)?;
            loop {
                check_cancelled(cancel)?;
                let n = match entry.read(&mut copy_buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => return Err(unwrap_malaka_io_error(err)),
                };
                let n_u64 = u64::try_from(n).map_err(|_| MalakaError::InvalidArchive {
                    reason: "read chunk exceeds u64",
                })?;
                extracted_bytes = extracted_bytes.saturating_add(n_u64);
                if extracted_bytes > MAX_EXTRACTED_SIZE {
                    return Err(MalakaError::FileTooLarge {
                        size: extracted_bytes,
                        max: MAX_EXTRACTED_SIZE,
                    });
                }
                out_file.write_all(&copy_buf[..n])?;
            }
            out_file.flush()?;
        }
    }

    Ok(guard)
}

/// Validates a tar entry relative path component-by-component using [`validate_decrypted_basename`].
pub(crate) fn validate_archive_entry_path(raw_path: &Path) -> Result<PathBuf, MalakaError> {
    let path_str = raw_path.to_str().ok_or(MalakaError::InvalidFilename {
        reason: "archive entry path is not valid UTF-8",
    })?;
    if path_str.is_empty() {
        return Err(MalakaError::InvalidArchive {
            reason: "archive entry path is empty",
        });
    }
    if path_str.starts_with('/') || path_str.contains('\\') {
        return Err(MalakaError::InvalidFilename {
            reason: "archive entry path is absolute or contains backslash",
        });
    }

    let trimmed = path_str.strip_suffix('/').unwrap_or(path_str);
    if trimmed.is_empty() {
        return Err(MalakaError::InvalidFilename {
            reason: "archive entry path is empty",
        });
    }

    let mut clean = PathBuf::new();
    for segment in trimmed.split('/') {
        let safe = validate_decrypted_basename(segment)?;
        clean.push(safe);
    }

    Ok(clean)
}

/// RAII guard for a sibling temporary extraction directory that removes itself on drop.
pub(crate) struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    pub(crate) fn create_sibling(parent_dir: &Path) -> Result<Self, MalakaError> {
        let pid = std::process::id();
        for _ in 0..32_u8 {
            let mut rand_bytes = [0_u8; 8];
            OsRng
                .try_fill_bytes(&mut rand_bytes)
                .map_err(|_| MalakaError::RandomGenerationFailed)?;
            let rand_hex = u64::from_le_bytes(rand_bytes);
            let candidate = parent_dir.join(format!(".malaka-dir-tmp-{pid}-{rand_hex:016x}"));

            match create_private_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        armed: true,
                    });
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(MalakaError::Io(err)),
            }
        }

        Err(MalakaError::OutputCollisionExhausted)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn commit<F>(mut self, resolve_target: F) -> Result<PathBuf, MalakaError>
    where
        F: Fn() -> Result<PathBuf, MalakaError>,
    {
        for _ in 0..64_u8 {
            let target = resolve_target()?;
            if fs::symlink_metadata(&target).is_ok() {
                continue;
            }
            match fs::rename(&self.path, &target) {
                Ok(()) => {
                    self.armed = false;
                    return Ok(target);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(err) => return Err(MalakaError::Io(err)),
            }
        }

        Err(MalakaError::OutputCollisionExhausted)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new().create(path)
    }
}

fn open_exclusive_extracted_file(path: &Path) -> Result<File, MalakaError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|err| {
        if err.kind() == ErrorKind::AlreadyExists {
            MalakaError::InvalidArchive {
                reason: "duplicate archive entry path",
            }
        } else {
            MalakaError::Io(err)
        }
    })
}

fn read_sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, MalakaError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let os_name = entry.file_name();
        let name = os_name
            .to_str()
            .filter(|s| !s.is_empty())
            .ok_or(MalakaError::InvalidFilename {
                reason: "directory contains a non-UTF-8 entry name",
            })?
            .to_owned();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn sanitized_mode(meta: &fs::Metadata, default_mode: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = default_mode;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        default_mode
    }
}

fn metadata_mtime(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |dur| dur.as_secs())
}

fn check_cancelled(cancel: &AtomicBool) -> Result<(), MalakaError> {
    if cancel.load(Ordering::Acquire) {
        Err(MalakaError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn wrap_malaka_io_error(err: MalakaError) -> io::Error {
    io::Error::other(err)
}

pub(crate) fn unwrap_malaka_io_error(err: io::Error) -> MalakaError {
    let is_malaka = matches!(err.get_ref(), Some(inner) if inner.is::<MalakaError>());
    if is_malaka {
        if let Some(inner) = err.into_inner() {
            if let Ok(malaka) = inner.downcast::<MalakaError>() {
                return *malaka;
            }
        }
        return MalakaError::InvalidArchive {
            reason: "archive stream failed",
        };
    }
    MalakaError::Io(err)
}

struct FilePackReader<'a, R, F> {
    inner: R,
    bytes_processed: &'a mut u64,
    total_bytes: u64,
    cancel: &'a AtomicBool,
    on_progress: &'a mut F,
}

impl<R: Read, F: FnMut(ProgressUpdate)> Read for FilePackReader<'_, R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(wrap_malaka_io_error(MalakaError::Cancelled));
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            *self.bytes_processed = self.bytes_processed.saturating_add(n_u64);
            if *self.bytes_processed > MAX_FILE_SIZE {
                return Err(wrap_malaka_io_error(MalakaError::FileTooLarge {
                    size: *self.bytes_processed,
                    max: MAX_FILE_SIZE,
                }));
            }
            (self.on_progress)(ProgressUpdate {
                stage: OperationStage::Encrypting,
                bytes_processed: *self.bytes_processed,
                total_bytes: self.total_bytes,
            });
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("malaka-archive-unit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn already_compressed_extension_is_case_insensitive() {
        for name in [
            "photo.jpg",
            "PHOTO.JPEG",
            "clip.Mp4",
            "archive.zip",
            "doc.PDF",
            "sheet.xlsx",
            "vault.mlk",
            "img.AVIF",
        ] {
            assert!(
                is_already_compressed_extension(name),
                "{name} should be detected as already compressed"
            );
        }

        for name in [
            "notes.txt",
            "report.csv",
            "code.rs",
            "README",
            ".bashrc",
            "data.json",
            "archive.tar",
        ] {
            assert!(
                !is_already_compressed_extension(name),
                "{name} should be considered compressible"
            );
        }
    }

    #[test]
    fn resolve_compression_follows_policy_rules() {
        assert_eq!(
            resolve_compression(CompressionPolicy::Auto, false, "photo.jpg").0,
            CompressionId::None,
            "Auto should skip already-compressed single files"
        );
        assert_eq!(
            resolve_compression(CompressionPolicy::Auto, false, "notes.txt"),
            (CompressionId::Deflate, Compression::new(6)),
            "Auto should compress compressible single files at level 6"
        );
        assert_eq!(
            resolve_compression(CompressionPolicy::Auto, true, "photos.jpg"),
            (CompressionId::Deflate, Compression::new(6)),
            "Auto should always compress directories at level 6"
        );
        assert_eq!(
            resolve_compression(CompressionPolicy::Balanced, false, "photo.jpg"),
            (CompressionId::Deflate, Compression::new(6)),
            "Balanced should force level 6"
        );
        assert_eq!(
            resolve_compression(CompressionPolicy::Max, false, "photo.jpg"),
            (CompressionId::Deflate, Compression::new(9)),
            "Max should force level 9"
        );
        assert_eq!(
            resolve_compression(CompressionPolicy::None, true, "folder"),
            (CompressionId::None, Compression::none()),
            "None should disable compression"
        );
    }

    #[test]
    fn validate_archive_entry_path_rejects_traversal_and_unsafe_segments() {
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "../evil.txt",
            "a/../../evil.txt",
            "./file.txt",
            "a/./file.txt",
            "a\\b.txt",
            "a//b.txt",
            "C:evil.txt",
            "sub/CON.txt",
            "sub/bad\0name.txt",
        ] {
            assert!(
                validate_archive_entry_path(Path::new(bad)).is_err(),
                "unsafe archive path {bad:?} must be rejected"
            );
        }

        for good in [
            "file.txt",
            "sub/dir/file.txt",
            "empty_dir/",
            ".hidden/.env",
            "unicodé/日本語.txt",
        ] {
            assert!(
                validate_archive_entry_path(Path::new(good)).is_ok(),
                "safe archive path {good:?} should be accepted"
            );
        }
    }

    #[test]
    fn scan_directory_counts_files_and_rejects_symlinks() {
        let dir = temp_dir("scan");
        let root = dir.join("my-folder");
        fs::create_dir_all(root.join("nested/empty")).expect("mkdirs");
        fs::write(root.join("a.txt"), b"hello").expect("write a");
        fs::write(root.join("nested/b.txt"), b"world!").expect("write b");

        let scan = scan_directory(&root).expect("scan should succeed");
        assert_eq!(scan.dir_name, "my-folder", "dir_name mismatch");
        assert_eq!(scan.parent_dir, dir, "parent_dir mismatch");
        assert_eq!(scan.file_count, 2, "file_count mismatch");
        assert_eq!(scan.total_bytes, 11, "total_bytes mismatch");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt"))
                .expect("create symlink");
            assert!(
                matches!(scan_directory(&root), Err(MalakaError::SymlinkNotSupported)),
                "directory containing symlink must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
