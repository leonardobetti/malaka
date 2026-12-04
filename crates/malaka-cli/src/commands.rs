//! Subcommand handlers for `malaka lock`, `malaka unlock`, and `malaka inspect`.

use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail};
use malaka_core::naming::validate_lock_input;
use malaka_core::{
    AuthMode, EncryptOptions, HeaderInfo, OperationStage, Passphrase, PassphraseStrength,
    ProgressUpdate, decrypt_file_with_progress, encrypt_path_with_options, evaluate_passphrase,
    inspect_file, resolve_lock_output_path, scan_directory,
};
use zeroize::Zeroizing;

/// Output styling mode based on whether the stream is an interactive terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColorMode {
    /// Emit ANSI escape sequences for terminal colors.
    Ansi,
    /// Emit plain unstyled text for pipes, redirects, and tests.
    Plain,
}

impl ColorMode {
    fn for_stdout() -> Self {
        if io::stdout().is_terminal() {
            Self::Ansi
        } else {
            Self::Plain
        }
    }

    fn for_stderr() -> Self {
        if io::stderr().is_terminal() {
            Self::Ansi
        } else {
            Self::Plain
        }
    }
}

/// Source for passphrase input in scriptable CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PassphraseSource {
    /// Prompt interactively with echo disabled via `rpassword`.
    InteractivePrompt,
    /// Read one line from stdin (for automated tests and controlled piping).
    Stdin,
}

/// Returns the user-facing Key Type label for an `.mlk` [`AuthMode`].
pub(crate) fn key_type_label(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::Passphrase => "Passphrase",
        AuthMode::Fido2 => "FIDO2 USB",
        AuthMode::Pin => "PIN",
        _ => "Unknown",
    }
}

/// Formats a byte count into a human-friendly size string.
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        let whole = bytes / GIB;
        let tenth = ((bytes % GIB) * 10) / GIB;
        format!("{whole}.{tenth} GiB")
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let tenth = ((bytes % MIB) * 10) / MIB;
        format!("{whole}.{tenth} MiB")
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenth = ((bytes % KIB) * 10) / KIB;
        format!("{whole}.{tenth} KiB")
    } else {
        format!("{bytes} B")
    }
}

/// Target kind for `malaka lock` status and completion messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockTargetKind {
    File,
    Folder,
}

/// Executes `malaka lock <file-or-dir>`.
pub(crate) fn run_lock(args: &crate::cli::LockArgs) -> anyhow::Result<()> {
    let target_kind = if std::fs::metadata(&args.file).is_ok_and(|meta| meta.is_dir()) {
        LockTargetKind::Folder
    } else {
        LockTargetKind::File
    };
    let (size_bytes, dir_file_count) = match target_kind {
        LockTargetKind::Folder => {
            let scan = scan_directory(&args.file)
                .with_context(|| format!("cannot lock '{}'", args.file.display()))?;
            (scan.total_bytes, Some(scan.file_count))
        }
        LockTargetKind::File => {
            let input_info = validate_lock_input(&args.file)
                .with_context(|| format!("cannot lock '{}'", args.file.display()))?;
            (input_info.size_bytes, None)
        }
    };
    let preview_out = resolve_lock_output_path(&args.file)
        .with_context(|| format!("cannot resolve output path for '{}'", args.file.display()))?;

    let stderr_color = ColorMode::for_stderr();
    print_lock_header(
        &args.file,
        &preview_out,
        size_bytes,
        dir_file_count,
        stderr_color,
    );

    let source = if args.passphrase_stdin {
        PassphraseSource::Stdin
    } else {
        PassphraseSource::InteractivePrompt
    };
    let passphrase = read_lock_passphrase(source, stderr_color)?;

    let options = EncryptOptions::new(args.compression.into());
    let cancel = AtomicBool::new(false);
    let mut progress_printer = CliProgressPrinter::new(stderr_color);
    let out_path = encrypt_path_with_options(&args.file, &passphrase, options, &cancel, |update| {
        progress_printer.update(update);
    })
    .with_context(|| format!("encryption failed for '{}'", args.file.display()))?;
    progress_printer.finish();

    print_lock_completion(&out_path, &args.file, target_kind);
    Ok(())
}

/// Executes `malaka unlock <file>`.
pub(crate) fn run_unlock(args: &crate::cli::UnlockArgs) -> anyhow::Result<()> {
    let header = inspect_file(&args.file)
        .with_context(|| format!("cannot inspect '{}'", args.file.display()))?;

    let key_type = key_type_label(header.auth_mode);
    print_detected_key_type(key_type);

    if header.auth_mode != AuthMode::Passphrase {
        bail!(
            "cannot unlock '{}': Key Type '{key_type}' is reserved for Release 2 and is not supported in v1",
            args.file.display()
        );
    }

    let source = if args.passphrase_stdin {
        PassphraseSource::Stdin
    } else {
        PassphraseSource::InteractivePrompt
    };
    let passphrase = read_unlock_passphrase(source)?;

    let stderr_color = ColorMode::for_stderr();
    let cancel = AtomicBool::new(false);
    let mut progress_printer = CliProgressPrinter::new(stderr_color);
    let out_path = decrypt_file_with_progress(&args.file, &passphrase, &cancel, |update| {
        progress_printer.update(update);
    })
    .with_context(|| format!("decryption failed for '{}'", args.file.display()))?;
    progress_printer.finish();

    print_unlock_completion(&out_path, &args.file);
    Ok(())
}

/// Executes `malaka inspect <file>`.
pub(crate) fn run_inspect(args: &crate::cli::InspectArgs) -> anyhow::Result<()> {
    let header = inspect_file(&args.file)
        .with_context(|| format!("cannot inspect '{}'", args.file.display()))?;

    let mut rendered = String::new();
    if args.json {
        write_inspect_json(&mut rendered, &args.file, &header)
            .context("failed to format inspect JSON output")?;
    } else {
        let color = ColorMode::for_stdout();
        write_inspect_human(&mut rendered, &args.file, &header, color)
            .context("failed to format inspect summary")?;
    }

    print_stdout_block(&rendered);
    Ok(())
}

fn read_lock_passphrase(
    source: PassphraseSource,
    stderr_color: ColorMode,
) -> anyhow::Result<Passphrase> {
    match source {
        PassphraseSource::InteractivePrompt => {
            let mut first = Zeroizing::new(
                rpassword::prompt_password("Enter passphrase: ")
                    .context("failed to read passphrase from terminal")?,
            );
            if first.is_empty() {
                bail!("passphrase cannot be empty");
            }

            let strength = evaluate_passphrase(first.as_str());
            print_strength_summary(&strength, stderr_color);

            let second = Zeroizing::new(
                rpassword::prompt_password("Confirm passphrase: ")
                    .context("failed to read confirmation passphrase from terminal")?,
            );
            if first.as_str() != second.as_str() {
                bail!("passphrases do not match");
            }

            Ok(Passphrase::from(std::mem::take(&mut *first)))
        }
        PassphraseSource::Stdin => {
            let passphrase = read_passphrase_from_stdin()?;
            let strength = evaluate_passphrase(passphrase.as_str());
            print_strength_summary(&strength, stderr_color);
            Ok(passphrase)
        }
    }
}

fn read_unlock_passphrase(source: PassphraseSource) -> anyhow::Result<Passphrase> {
    match source {
        PassphraseSource::InteractivePrompt => {
            let mut raw = Zeroizing::new(
                rpassword::prompt_password("Enter passphrase: ")
                    .context("failed to read passphrase from terminal")?,
            );
            Ok(Passphrase::from(std::mem::take(&mut *raw)))
        }
        PassphraseSource::Stdin => read_passphrase_from_stdin(),
    }
}

fn read_passphrase_from_stdin() -> anyhow::Result<Passphrase> {
    let mut line = Zeroizing::new(String::new());
    let mut stdin = io::stdin().lock();
    let bytes = stdin
        .read_line(&mut line)
        .context("failed to read passphrase from stdin")?;
    if bytes == 0 {
        bail!("stdin ended without providing a passphrase");
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        bail!("passphrase from stdin cannot be empty");
    }
    Ok(Passphrase::from(std::mem::take(&mut *line)))
}

#[expect(
    clippy::print_stdout,
    reason = "intentional stdout output for inspect command"
)]
fn print_stdout_block(text: &str) {
    print!("{text}");
}

#[expect(
    clippy::print_stdout,
    reason = "intentional stdout output displaying detected key type before unlock"
)]
fn print_detected_key_type(key_type: &str) {
    println!("Key Type: {key_type}");
}

#[expect(
    clippy::print_stdout,
    reason = "intentional stdout completion output for malaka lock"
)]
fn print_lock_completion(out_path: &Path, original_path: &Path, target_kind: LockTargetKind) {
    println!("Locked: {}", out_path.display());
    let kind_label = match target_kind {
        LockTargetKind::File => "file",
        LockTargetKind::Folder => "folder",
    };
    println!(
        "Note: Original {kind_label} left untouched at {}",
        original_path.display()
    );
}

#[expect(
    clippy::print_stdout,
    reason = "intentional stdout completion output for malaka unlock"
)]
fn print_unlock_completion(out_path: &Path, original_mlk: &Path) {
    if out_path.is_dir() {
        println!("Unlocked folder: {}", out_path.display());
    } else {
        println!("Unlocked: {}", out_path.display());
    }
    println!(
        "Note: Original .mlk file left untouched at {}",
        original_mlk.display()
    );
}

#[expect(
    clippy::print_stderr,
    reason = "intentional stderr status banner before passphrase prompt"
)]
fn print_lock_header(
    input: &Path,
    preview_output: &Path,
    size_bytes: u64,
    dir_file_count: Option<usize>,
    color: ColorMode,
) {
    let size = format_bytes(size_bytes);
    let summary = match dir_file_count {
        Some(1) => format!("1 file, {size}"),
        Some(count) => format!("{count} files, {size}"),
        None => size,
    };
    match color {
        ColorMode::Ansi => {
            eprintln!(
                "\x1b[1;36mMalaka Lock\x1b[0m  {} ({summary}) -> \x1b[32m{}\x1b[0m",
                input.display(),
                preview_output.display()
            );
        }
        ColorMode::Plain => {
            eprintln!(
                "Malaka Lock  {} ({summary}) -> {}",
                input.display(),
                preview_output.display()
            );
        }
    }
}

#[expect(
    clippy::print_stderr,
    reason = "intentional stderr strength summary during passphrase entry"
)]
fn print_strength_summary(strength: &PassphraseStrength, color: ColorMode) {
    let meter = render_ascii_strength_bar(strength.score, color);
    eprintln!(
        "Strength: {meter} {} (score {}/4, est. crack time: {})",
        strength.label, strength.score, strength.crack_time_display
    );
    if strength.score <= 1 {
        eprintln!(
            "{}Weak passphrase: consider adding more random words. Continuing anyway.",
            if color == ColorMode::Ansi {
                "\x1b[33mWarning:\x1b[0m "
            } else {
                "Warning: "
            }
        );
    }
    if let Some(warning) = &strength.warning
        && !warning.is_empty()
    {
        eprintln!("  Note: {warning}");
    }
    for suggestion in &strength.suggestions {
        eprintln!("  Hint: {suggestion}");
    }
}

fn render_ascii_strength_bar(score: u8, color: ColorMode) -> String {
    let filled = usize::from(score.min(4));
    let bar: String = (0..4)
        .map(|idx| if idx < filled { '█' } else { '░' })
        .collect();
    if color == ColorMode::Plain {
        return format!("[{bar}]");
    }
    let ansi = match score {
        0 | 1 => "\x1b[31m",
        2 => "\x1b[33m",
        3 => "\x1b[32m",
        _ => "\x1b[36m",
    };
    format!("[{ansi}{bar}\x1b[0m]")
}

/// Formats a human-readable `.mlk` header summary for `malaka inspect`.
pub(crate) fn write_inspect_human(
    out: &mut String,
    file_path: &Path,
    header: &HeaderInfo,
    color: ColorMode,
) -> std::fmt::Result {
    let key_type = key_type_label(header.auth_mode);
    let r2_note = match header.auth_mode {
        AuthMode::Passphrase => "",
        AuthMode::Fido2 | AuthMode::Pin => " (Release 2 — unsupported in v1)",
        _ => " (unsupported)",
    };

    let (title_open, title_close, label_open, label_close, key_open, key_close) = match color {
        ColorMode::Ansi => (
            "\x1b[1;36m",
            "\x1b[0m",
            "\x1b[2m",
            "\x1b[0m",
            match header.auth_mode {
                AuthMode::Passphrase => "\x1b[1;32m",
                AuthMode::Fido2 => "\x1b[1;35m",
                AuthMode::Pin => "\x1b[1;33m",
                _ => "\x1b[1;31m",
            },
            "\x1b[0m",
        ),
        ColorMode::Plain => ("", "", "", "", "", ""),
    };

    writeln!(out, "{title_open}Malaka .mlk Container{title_close}")?;
    writeln!(
        out,
        "{label_open}File:{label_close}           {}",
        file_path.display()
    )?;
    writeln!(
        out,
        "{label_open}Format Version:{label_close} {}",
        header.version
    )?;
    writeln!(
        out,
        "{label_open}Key Type:{label_close}       {key_open}{key_type}{key_close}{r2_note}"
    )?;
    writeln!(
        out,
        "{label_open}KDF:{label_close}            {} (m={} KiB, t={}, p={})",
        header.kdf_id, header.argon2_m_kib, header.argon2_t_cost, header.argon2_p_cost
    )?;
    writeln!(
        out,
        "{label_open}Cipher:{label_close}         {}",
        header.cipher_id
    )?;
    writeln!(
        out,
        "{label_open}Chunk Size:{label_close}     {} bytes ({})",
        header.chunk_size,
        format_bytes(u64::from(header.chunk_size))
    )?;
    Ok(())
}

/// Formats an `.mlk` header summary as valid JSON without external JSON dependencies.
pub(crate) fn write_inspect_json(
    out: &mut String,
    file_path: &Path,
    header: &HeaderInfo,
) -> std::fmt::Result {
    let file_str = file_path.to_string_lossy();
    let escaped_file = escape_json_string(&file_str);
    let key_type = key_type_label(header.auth_mode);
    let kdf_name = header.kdf_id.to_string();
    let cipher_name = header.cipher_id.to_string();

    writeln!(out, "{{")?;
    writeln!(out, "  \"file\": \"{escaped_file}\",")?;
    writeln!(out, "  \"format_version\": {},", header.version)?;
    writeln!(out, "  \"key_type\": \"{key_type}\",")?;
    writeln!(out, "  \"auth_mode_id\": {},", header.auth_mode.as_u8())?;
    writeln!(out, "  \"kdf\": \"{kdf_name}\",")?;
    writeln!(out, "  \"argon2_m_kib\": {},", header.argon2_m_kib)?;
    writeln!(out, "  \"argon2_t_cost\": {},", header.argon2_t_cost)?;
    writeln!(out, "  \"argon2_p_cost\": {},", header.argon2_p_cost)?;
    writeln!(out, "  \"cipher\": \"{cipher_name}\",")?;
    writeln!(out, "  \"chunk_size\": {}", header.chunk_size)?;
    writeln!(out, "}}")?;
    Ok(())
}

fn escape_json_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out
}

struct CliProgressPrinter {
    color: ColorMode,
    last_stage: Option<OperationStage>,
    last_percent: Option<u64>,
    wrote_line: bool,
}

impl CliProgressPrinter {
    fn new(color: ColorMode) -> Self {
        Self {
            color,
            last_stage: None,
            last_percent: None,
            wrote_line: false,
        }
    }

    #[expect(
        clippy::print_stderr,
        reason = "intentional stderr progress indicator during CLI encrypt/decrypt"
    )]
    fn update(&mut self, update: ProgressUpdate) {
        let pct = progress_percent(update.bytes_processed, update.total_bytes);
        if self.last_stage == Some(update.stage) && self.last_percent == Some(pct) {
            return;
        }
        self.last_stage = Some(update.stage);
        self.last_percent = Some(pct);

        let stage_label = match update.stage {
            OperationStage::DerivingKey => "Deriving key (Argon2id)...",
            OperationStage::Encrypting => "Encrypting...",
            OperationStage::Decrypting => "Decrypting...",
            OperationStage::Finalizing => "Finalizing...",
            _ => "Processing...",
        };

        if self.color == ColorMode::Ansi {
            let mut stderr = io::stderr().lock();
            let _ = write!(
                stderr,
                "\r\x1b[2K{stage_label} {pct:>3}% ({} / {})",
                format_bytes(update.bytes_processed),
                format_bytes(update.total_bytes)
            );
            let _ = stderr.flush();
            self.wrote_line = true;
        } else if matches!(
            update.stage,
            OperationStage::DerivingKey | OperationStage::Finalizing
        ) {
            eprintln!("{stage_label}");
        }
    }

    #[expect(
        clippy::print_stderr,
        reason = "intentional stderr line termination after progress indicator"
    )]
    fn finish(&mut self) {
        if self.wrote_line {
            eprintln!();
            self.wrote_line = false;
        }
    }
}

impl Drop for CliProgressPrinter {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) fn progress_percent(processed: u64, total: u64) -> u64 {
    if total == 0 {
        return 100;
    }
    processed.saturating_mul(100).saturating_div(total).min(100)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use malaka_core::{AuthMode, HeaderInfo};

    use super::*;

    fn sample_header(auth_mode: AuthMode) -> HeaderInfo {
        HeaderInfo::with_params(auth_mode, 65_536, 3, 4, 65_536, [0x11; 16], [0x22; 16])
            .expect("valid header")
    }

    #[test]
    fn inspect_human_formats_all_auth_modes() {
        let path = PathBuf::from("vault/secret.mlk");
        for (mode, expected_label, expects_r2_note) in [
            (AuthMode::Passphrase, "Passphrase", false),
            (AuthMode::Fido2, "FIDO2 USB", true),
            (AuthMode::Pin, "PIN", true),
        ] {
            let mut out = String::new();
            write_inspect_human(&mut out, &path, &sample_header(mode), ColorMode::Plain)
                .expect("human formatting should succeed");

            assert!(out.contains("Format Version: 1"), "missing version: {out}");
            assert!(
                out.contains(&format!("Key Type:       {expected_label}")),
                "missing key type {expected_label}: {out}"
            );
            assert!(
                out.contains("Argon2id (m=65536 KiB, t=3, p=4)"),
                "missing KDF info: {out}"
            );
            assert!(
                out.contains("Cipher:         XChaCha20-Poly1305"),
                "missing cipher: {out}"
            );
            assert!(
                out.contains("Chunk Size:     65536 bytes (64.0 KiB)"),
                "missing chunk size: {out}"
            );
            assert_eq!(
                out.contains("Release 2"),
                expects_r2_note,
                "unexpected R2 note state for {mode:?}: {out}"
            );
        }
    }

    #[test]
    fn inspect_json_escapes_path_and_formats_all_fields() {
        let path = PathBuf::from("dir\\quote\"file.mlk");
        let mut out = String::new();
        write_inspect_json(&mut out, &path, &sample_header(AuthMode::Fido2))
            .expect("json formatting should succeed");

        assert!(out.contains("\"file\": \"dir\\\\quote\\\"file.mlk\""));
        assert!(out.contains("\"format_version\": 1"));
        assert!(out.contains("\"key_type\": \"FIDO2 USB\""));
        assert!(out.contains("\"auth_mode_id\": 2"));
        assert!(out.contains("\"kdf\": \"Argon2id\""));
        assert!(out.contains("\"argon2_m_kib\": 65536"));
        assert!(out.contains("\"argon2_t_cost\": 3"));
        assert!(out.contains("\"argon2_p_cost\": 4"));
        assert!(out.contains("\"cipher\": \"XChaCha20-Poly1305\""));
        assert!(out.contains("\"chunk_size\": 65536"));
    }
}
