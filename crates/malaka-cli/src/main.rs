//! Malaka CLI and interactive TUI entry point.

#![forbid(unsafe_code)]

mod cli;
mod commands;
mod tui;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    let parsed = Cli::parse();
    match parsed.command {
        Some(Command::Lock(args)) => commands::run_lock(&args),
        Some(Command::Unlock(args)) => commands::run_unlock(&args),
        Some(Command::Inspect(args)) => commands::run_inspect(&args),
        Some(Command::Tui(args)) => tui::run(args.dir),
        None => tui::run(None),
    }
}

#[expect(
    clippy::print_stderr,
    reason = "top-level CLI error reporting to stderr"
)]
fn report_error(err: &anyhow::Error) {
    eprintln!("Error: {err:#}");
}
