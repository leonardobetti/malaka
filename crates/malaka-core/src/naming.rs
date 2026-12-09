//! Single-file validation, size limits, basename sanitization, and collision-safe path resolution.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::MalakaError;
use crate::format::PayloadKind;

/// Maximum permitted plaintext file size in v1 (`1 GiB` = `1_073_741_824` bytes).
pub const MAX_FILE_SIZE: u64 = 1_073_741_824;

/// File extension used for encrypted Malaka containers.
pub const MLK_EXTENSION: &str = "mlk";

/// Maximum collision suffix attempts before aborting.
const MAX_COLLISION_ATTEMPTS: u32 = 100_000;

/// Windows reserved device names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validated metadata for an input file prior to KDF or streaming I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidatedInput {
    /// Parent directory where sibling temp/output files are written.
    pub parent_dir: PathBuf,
    /// Original UTF-8 basename of the input file.
    pub file_name: String,
    /// Input file size in bytes.
    pub size_bytes: u64,
}

/// Validates an input file for encryption: rejects directories, non-regular files,
/// files > 1 GiB, and basenames that cannot be safely restored on decrypt.
///
/// # Errors
///
/// Returns [`MalakaError::DirectoryNotSupported`], [`MalakaError::NotARegularFile`],
/// [`MalakaError::FileTooLarge`], [`MalakaError::InvalidFilename`], or [`MalakaError::Io`].
pub fn validate_lock_input(path: &Path) -> Result<ValidatedInput, MalakaError> {
    let meta = fs::metadata(path)?;
    validate_lock_metadata(path, &meta, None)
}

pub(crate) fn validate_lock_file_handle(
    path: &Path,
    file: &fs::File,
) -> Result<ValidatedInput, MalakaError> {
    let meta = file.metadata()?;
    validate_lock_metadata(path, &meta, None)
}

pub(crate) fn validate_lock_input_with_override(
    path: &Path,
    display_name_override: Option<&str>,
) -> Result<ValidatedInput, MalakaError> {
    let meta = fs::metadata(path)?;
    validate_lock_metadata(path, &meta, display_name_override)
}

pub(crate) fn validate_lock_file_handle_with_override(
    path: &Path,
    file: &fs::File,
    display_name_override: Option<&str>,
) -> Result<ValidatedInput, MalakaError> {
    let meta = file.metadata()?;
    validate_lock_metadata(path, &meta, display_name_override)
}

fn validate_lock_metadata(
    path: &Path,
    meta: &fs::Metadata,
    display_name_override: Option<&str>,
) -> Result<ValidatedInput, MalakaError> {
    let mut info = extract_regular_file_info(path, meta)?;
    if let Some(override_name) = display_name_override {
        let safe_override = validate_decrypted_basename(override_name)?;
        safe_override.clone_into(&mut info.file_name);
    } else {
        let _ = validate_decrypted_basename(&info.file_name)?;
    }
    if info.size_bytes > MAX_FILE_SIZE {
        return Err(MalakaError::FileTooLarge {
            size: info.size_bytes,
            max: MAX_FILE_SIZE,
        });
    }
    Ok(info)
}

/// Validates an input `.mlk` file for decryption: rejects directories and non-regular files.
///
/// # Errors
///
/// Returns [`MalakaError::DirectoryNotSupported`], [`MalakaError::NotARegularFile`],
/// [`MalakaError::InvalidFilename`], or [`MalakaError::Io`].
pub fn validate_unlock_input(path: &Path) -> Result<ValidatedInput, MalakaError> {
    let meta = fs::metadata(path)?;
    extract_regular_file_info(path, &meta)
}

pub(crate) fn validate_unlock_file_handle(
    path: &Path,
    file: &fs::File,
) -> Result<ValidatedInput, MalakaError> {
    let meta = file.metadata()?;
    extract_regular_file_info(path, &meta)
}

fn extract_regular_file_info(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<ValidatedInput, MalakaError> {
    if meta.is_dir() {
        return Err(MalakaError::DirectoryNotSupported);
    }
    if !meta.is_file() {
        return Err(MalakaError::NotARegularFile);
    }

    let file_name = path
        .file_name()
        .and_then(|os| os.to_str())
        .filter(|name| !name.is_empty())
        .ok_or(MalakaError::InvalidFilename {
            reason: "input path has no valid UTF-8 filename",
        })?
        .to_owned();

    let parent_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };

    Ok(ValidatedInput {
        parent_dir,
        file_name,
        size_bytes: meta.len(),
    })
}

/// Validates a decrypted basename against path traversal, control characters, and OS reserved names.
///
/// # Errors
///
/// Returns [`MalakaError::InvalidFilename`] if `name` is empty, `.` or `..`, contains
/// path separators (`/`, `\`), NUL or control characters, a Windows drive prefix, or
/// a Windows reserved device name.
pub fn validate_decrypted_basename(name: &str) -> Result<&str, MalakaError> {
    if name.is_empty() {
        return Err(MalakaError::InvalidFilename {
            reason: "decrypted filename is empty",
        });
    }
    if name == "." || name == ".." {
        return Err(MalakaError::InvalidFilename {
            reason: "decrypted filename cannot be '.' or '..'",
        });
    }
    if name.contains('/') || name.contains('\\') {
        return Err(MalakaError::InvalidFilename {
            reason: "decrypted filename contains a path separator",
        });
    }
    if name.chars().any(char::is_control) {
        return Err(MalakaError::InvalidFilename {
            reason: "decrypted filename contains control or NUL characters",
        });
    }

    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(MalakaError::InvalidFilename {
            reason: "decrypted filename contains a drive prefix",
        });
    }

    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper_stem = stem.to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&upper_stem.as_str()) {
        return Err(MalakaError::InvalidFilename {
            reason: "decrypted filename uses a reserved OS device name",
        });
    }

    Ok(name)
}

/// Resolves a collision-free output path for locking `input_path`.
///
/// For regular files, strips the final extension (`alice.png` -> `alice.mlk`) while preserving
/// dotfiles (`.bashrc` -> `.bashrc.mlk`). For directories, appends `.mlk` directly to the full
/// directory name (`v1.0` -> `v1.0.mlk`, `my-folder` -> `my-folder.mlk`).
/// Appends deterministic collision suffixes (`alice (1).mlk`, `alice (2).mlk`, ...) without
/// overwriting existing files.
///
/// # Errors
///
/// Returns [`MalakaError::InvalidFilename`] if `input_path` has no valid UTF-8 filename,
/// or [`MalakaError::OutputCollisionExhausted`] if no free candidate path is found.
pub fn resolve_lock_output_path(input_path: &Path) -> Result<PathBuf, MalakaError> {
    let parent_dir = match input_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let file_name = input_path
        .file_name()
        .and_then(|os| os.to_str())
        .filter(|name| !name.is_empty())
        .ok_or(MalakaError::InvalidFilename {
            reason: "input path has no valid UTF-8 filename",
        })?;

    let is_dir = fs::symlink_metadata(input_path).is_ok_and(|meta| meta.is_dir());
    let stem = if is_dir {
        file_name
    } else {
        Path::new(file_name)
            .file_stem()
            .and_then(|os| os.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(file_name)
    };

    resolve_collision_free_path(parent_dir, stem, Some(MLK_EXTENSION))
}

/// Resolves a collision-free `.mlk` output path inside `output_dir` for `display_name`.
///
/// Validates `display_name` against traversal and reserved-name rules. For
/// [`PayloadKind::SingleFile`], strips the final extension (`alice.png` -> `alice.mlk`) while
/// preserving dotfiles (`.bashrc` -> `.bashrc.mlk`). For [`PayloadKind::DirectoryTar`], appends
/// `.mlk` directly to the full directory name (`v1.0` -> `v1.0.mlk`).
///
/// # Errors
///
/// Returns [`MalakaError::InvalidFilename`] if `display_name` fails safety validation, or
/// [`MalakaError::OutputCollisionExhausted`] if no free candidate path is found.
pub fn resolve_lock_output_path_in_dir(
    output_dir: &Path,
    display_name: &str,
    payload_kind: PayloadKind,
) -> Result<PathBuf, MalakaError> {
    let safe_name = validate_decrypted_basename(display_name)?;
    let stem = match payload_kind {
        PayloadKind::DirectoryTar => safe_name,
        PayloadKind::SingleFile => Path::new(safe_name)
            .file_stem()
            .and_then(|os| os.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(safe_name),
    };
    resolve_collision_free_path(output_dir, stem, Some(MLK_EXTENSION))
}

/// Resolves a collision-free output path in `dir` for a validated decrypted `basename`.
///
/// Validates `basename` against traversal and reserved-name rules, then appends
/// deterministic collision suffixes (`alice (1).png`, `alice (2).png`, ...) if needed.
///
/// # Errors
///
/// Returns [`MalakaError::InvalidFilename`] if `basename` fails safety validation, or
/// [`MalakaError::OutputCollisionExhausted`] if no free candidate path is found.
pub fn resolve_unlock_output_path(dir: &Path, basename: &str) -> Result<PathBuf, MalakaError> {
    let safe_name = validate_decrypted_basename(basename)?;
    let (stem, ext) = split_stem_and_extension(safe_name);
    resolve_collision_free_path(dir, stem, ext)
}

/// Resolves a collision-free output directory path in `dir` for a validated decrypted `dir_name`.
///
/// Unlike [`resolve_unlock_output_path`], directory names are never split on `.` so names such as
/// `v1.0` collide as `v1.0 (1)` rather than `v1 (1).0`.
///
/// # Errors
///
/// Returns [`MalakaError::InvalidFilename`] if `dir_name` fails safety validation, or
/// [`MalakaError::OutputCollisionExhausted`] if no free candidate path is found.
pub fn resolve_unlock_directory_path(dir: &Path, dir_name: &str) -> Result<PathBuf, MalakaError> {
    let safe_name = validate_decrypted_basename(dir_name)?;
    resolve_collision_free_path(dir, safe_name, None)
}

fn split_stem_and_extension(file_name: &str) -> (&str, Option<&str>) {
    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .and_then(|os| os.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(file_name);
    let ext = path.extension().and_then(|os| os.to_str());
    (stem, ext)
}

fn resolve_collision_free_path(
    dir: &Path,
    stem: &str,
    ext: Option<&str>,
) -> Result<PathBuf, MalakaError> {
    let base_name = format_filename(stem, None, ext);
    let first_candidate = dir.join(base_name);
    if !path_exists_no_follow(&first_candidate)? {
        return Ok(first_candidate);
    }

    for index in 1..=MAX_COLLISION_ATTEMPTS {
        let candidate_name = format_filename(stem, Some(index), ext);
        let candidate = dir.join(candidate_name);
        if !path_exists_no_follow(&candidate)? {
            return Ok(candidate);
        }
    }

    Err(MalakaError::OutputCollisionExhausted)
}

fn format_filename(stem: &str, suffix: Option<u32>, ext: Option<&str>) -> String {
    match (suffix, ext) {
        (None, None) => stem.to_owned(),
        (None, Some(extension)) => format!("{stem}.{extension}"),
        (Some(n), None) => format!("{stem} ({n})"),
        (Some(n), Some(extension)) => format!("{stem} ({n}).{extension}"),
    }
}

fn path_exists_no_follow(path: &Path) -> Result<bool, MalakaError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(MalakaError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("malaka-naming-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn rejects_traversal_and_reserved_names() {
        let bad_names = [
            "",
            ".",
            "..",
            "../secret.txt",
            "dir/file.txt",
            "dir\\file.txt",
            "bad\0name.txt",
            "bad\nname.txt",
            "C:",
            "C:evil.txt",
            "CON",
            "con.txt",
            "PRN",
            "AUX.bin",
            "NUL",
            "com1",
            "COM9.log",
            "lpt1",
            "LPT9.dat",
            "CON .txt",
        ];
        for name in bad_names {
            assert!(
                matches!(
                    validate_decrypted_basename(name),
                    Err(MalakaError::InvalidFilename { .. })
                ),
                "basename {name:?} should be rejected"
            );
        }

        let good_names = [
            "alice.png",
            ".bashrc",
            ".env.local",
            "README",
            "résumé 📄.txt",
        ];
        for name in good_names {
            assert_eq!(
                validate_decrypted_basename(name).expect("valid basename should pass"),
                name,
                "valid basename {name:?} should round-trip"
            );
        }
    }

    #[test]
    fn resolves_lock_and_unlock_collisions_and_dotfiles() {
        let dir = temp_dir("collisions");

        let alice = dir.join("alice.png");
        File::create(&alice).expect("create alice.png");
        assert_eq!(
            resolve_lock_output_path(&alice).expect("resolve lock path"),
            dir.join("alice.mlk"),
            "first lock path should be alice.mlk"
        );

        File::create(dir.join("alice.mlk")).expect("create alice.mlk");
        assert_eq!(
            resolve_lock_output_path(&alice).expect("resolve collided lock path"),
            dir.join("alice (1).mlk"),
            "colliding lock path should auto-suffix"
        );

        let dotfile = dir.join(".bashrc");
        File::create(&dotfile).expect("create .bashrc");
        assert_eq!(
            resolve_lock_output_path(&dotfile).expect("resolve dotfile lock path"),
            dir.join(".bashrc.mlk"),
            "dotfile lock path should preserve dotfile name"
        );

        assert_eq!(
            resolve_unlock_output_path(&dir, "alice.png").expect("resolve collided unlock path"),
            dir.join("alice (1).png"),
            "colliding unlock path should auto-suffix"
        );
        assert_eq!(
            resolve_unlock_output_path(&dir, ".bashrc").expect("resolve dotfile unlock path"),
            dir.join(".bashrc (1)"),
            "colliding dotfile unlock path should auto-suffix"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_single_file_and_1gib_limit() {
        let dir = temp_dir("limits");
        assert!(
            matches!(
                validate_lock_input(&dir),
                Err(MalakaError::DirectoryNotSupported)
            ),
            "directory must be rejected"
        );

        let reserved_src = dir.join("aux.c");
        File::create(&reserved_src).expect("create aux.c");
        assert!(
            matches!(
                validate_lock_input(&reserved_src),
                Err(MalakaError::InvalidFilename { .. })
            ),
            "reserved basename must be rejected prior to encryption"
        );

        let oversized = dir.join("too_big.bin");
        let file = File::create(&oversized).expect("create sparse file");
        file.set_len(MAX_FILE_SIZE + 1)
            .expect("extend sparse file to 1 GiB + 1");
        assert!(
            matches!(
                validate_lock_input(&oversized),
                Err(MalakaError::FileTooLarge { .. })
            ),
            "file over 1 GiB must be rejected"
        );

        let exact_limit = dir.join("exact_1gib.bin");
        let exact_file = File::create(&exact_limit).expect("create sparse 1 GiB file");
        exact_file
            .set_len(MAX_FILE_SIZE)
            .expect("extend sparse file to exact 1 GiB");
        let validated = validate_lock_input(&exact_limit).expect("exact 1 GiB file should pass");
        assert_eq!(validated.size_bytes, MAX_FILE_SIZE, "size mismatch");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_directory_lock_and_unlock_paths_without_splitting_dots() {
        let dir = temp_dir("dir_naming");
        let dotted_dir = dir.join("v1.0");
        fs::create_dir_all(&dotted_dir).expect("create v1.0 dir");

        assert_eq!(
            resolve_lock_output_path(&dotted_dir).expect("resolve dir lock path"),
            dir.join("v1.0.mlk"),
            "dotted directory should append .mlk without stripping .0"
        );
        File::create(dir.join("v1.0.mlk")).expect("create v1.0.mlk");
        assert_eq!(
            resolve_lock_output_path(&dotted_dir).expect("resolve collided dir lock path"),
            dir.join("v1.0 (1).mlk"),
            "collided dotted directory lock should auto-suffix"
        );

        assert_eq!(
            resolve_unlock_directory_path(&dir, "v1.0").expect("resolve collided dir unlock path"),
            dir.join("v1.0 (1)"),
            "collided dotted directory unlock must not split on dot"
        );
        assert_eq!(
            resolve_unlock_directory_path(&dir, "fresh-dir").expect("resolve fresh dir unlock"),
            dir.join("fresh-dir"),
            "non-colliding directory unlock should keep original name"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
