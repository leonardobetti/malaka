//! Command-line interface definitions for `malaka` using `clap` v4.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use malaka_core::CompressionPolicy;

/// Top-level CLI parser for Malaka.
#[derive(Debug, Parser)]
#[command(
    name = "malaka-cli",
    version,
    about = "100% offline .mlk file and folder encryption, decryption, and inspection",
    long_about = "Malaka encrypts and decrypts files and folders offline using Argon2id and chunked XChaCha20-Poly1305.\nRun without arguments or use `malaka-cli tui` to open the colorful interactive TUI."
)]
pub(crate) struct Cli {
    /// Optional subcommand; launches the interactive TUI when omitted.
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

/// Supported Malaka CLI subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Encrypt a file or folder into a sibling .mlk container, leaving the original untouched.
    Lock(LockArgs),
    /// Decrypt an .mlk container back to its original filename, leaving the .mlk untouched.
    Unlock(UnlockArgs),
    /// Inspect an .mlk container header without requiring a passphrase.
    Inspect(InspectArgs),
    /// Launch the interactive colorful terminal UI.
    Tui(TuiArgs),
}

/// Compression policy flag values for `malaka lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum CompressionArg {
    /// Skip already-compressed single files; Deflate level 6 for compressible files and folders.
    #[default]
    Auto,
    /// Always compress with Deflate level 6.
    Balanced,
    /// Always compress with Deflate level 9 (maximum compression).
    Max,
    /// Disable compression.
    None,
}

impl From<CompressionArg> for CompressionPolicy {
    fn from(arg: CompressionArg) -> Self {
        match arg {
            CompressionArg::Auto => Self::Auto,
            CompressionArg::Balanced => Self::Balanced,
            CompressionArg::Max => Self::Max,
            CompressionArg::None => Self::None,
        }
    }
}

/// Arguments for `malaka lock`.
#[derive(Debug, Args)]
pub(crate) struct LockArgs {
    /// Path to the input file or folder to encrypt.
    pub(crate) file: PathBuf,

    /// Compression policy applied before encryption.
    #[arg(long, value_enum, default_value_t = CompressionArg::Auto)]
    pub(crate) compression: CompressionArg,

    /// Read the passphrase from stdin instead of an interactive no-echo prompt.
    ///
    /// Security tradeoff: intended only for automated tests or controlled piping.
    /// Piping passphrases can expose secrets via shell history or process pipelines;
    /// prefer the interactive `rpassword` prompt for normal human use.
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
}

/// Arguments for `malaka unlock`.
#[derive(Debug, Args)]
pub(crate) struct UnlockArgs {
    /// Path to the .mlk container file to decrypt.
    pub(crate) file: PathBuf,

    /// Read the passphrase from stdin instead of an interactive no-echo prompt.
    ///
    /// Security tradeoff: intended only for automated tests or controlled piping.
    /// Piping passphrases can expose secrets via shell history or process pipelines;
    /// prefer the interactive `rpassword` prompt for normal human use.
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
}

/// Arguments for `malaka inspect`.
#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// Path to the .mlk container file to inspect.
    pub(crate) file: PathBuf,

    /// Output header metadata as formatted JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments for `malaka tui`.
#[derive(Debug, Args)]
pub(crate) struct TuiArgs {
    /// Optional starting directory for the TUI file browser.
    #[arg(value_name = "DIR")]
    pub(crate) dir: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn parses_default_no_subcommand_as_tui() {
        let cli = Cli::try_parse_from(["malaka"]).expect("bare invocation should parse");
        assert!(cli.command.is_none(), "bare invocation launches TUI");
    }

    #[test]
    fn parses_lock_subcommand_and_stdin_flag() {
        let cli = Cli::try_parse_from(["malaka", "lock", "alice.png", "--passphrase-stdin"])
            .expect("lock args should parse");
        match cli.command {
            Some(Command::Lock(args)) => {
                assert_eq!(args.file, PathBuf::from("alice.png"));
                assert_eq!(args.compression, CompressionArg::Auto);
                assert!(args.passphrase_stdin);
            }
            other => panic!("expected Lock command, got {other:?}"),
        }
    }

    #[test]
    fn parses_lock_compression_variants() {
        for (flag_val, expected) in [
            ("auto", CompressionArg::Auto),
            ("balanced", CompressionArg::Balanced),
            ("max", CompressionArg::Max),
            ("none", CompressionArg::None),
        ] {
            let cli = Cli::try_parse_from(["malaka", "lock", "folder", "--compression", flag_val])
                .expect("lock compression flag should parse");
            match cli.command {
                Some(Command::Lock(args)) => {
                    assert_eq!(args.file, PathBuf::from("folder"));
                    assert_eq!(args.compression, expected);
                    assert!(!args.passphrase_stdin);
                }
                other => panic!("expected Lock command, got {other:?}"),
            }
        }
    }

    #[test]
    fn parses_unlock_subcommand() {
        let cli =
            Cli::try_parse_from(["malaka", "unlock", "alice.mlk"]).expect("unlock args parse");
        match cli.command {
            Some(Command::Unlock(args)) => {
                assert_eq!(args.file, PathBuf::from("alice.mlk"));
                assert!(!args.passphrase_stdin);
            }
            other => panic!("expected Unlock command, got {other:?}"),
        }
    }

    #[test]
    fn parses_inspect_subcommand_with_json() {
        let cli = Cli::try_parse_from(["malaka", "inspect", "--json", "secret.mlk"])
            .expect("inspect args should parse");
        match cli.command {
            Some(Command::Inspect(args)) => {
                assert_eq!(args.file, PathBuf::from("secret.mlk"));
                assert!(args.json);
            }
            other => panic!("expected Inspect command, got {other:?}"),
        }
    }

    #[test]
    fn parses_tui_subcommand_with_optional_dir() {
        let cli = Cli::try_parse_from(["malaka", "tui", "/tmp"]).expect("tui args should parse");
        match cli.command {
            Some(Command::Tui(args)) => {
                assert_eq!(args.dir, Some(PathBuf::from("/tmp")));
            }
            other => panic!("expected Tui command, got {other:?}"),
        }
    }
}
