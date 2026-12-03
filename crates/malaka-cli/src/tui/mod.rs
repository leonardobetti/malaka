//! Interactive Bubble Tea-inspired terminal UI powered by `ratatui` and `crossterm`.

mod state;
mod theme;
mod ui;

use std::io::{self, IsTerminal, Stdout};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use self::state::{AppState, LoopControl};

const EVENT_POLL_MS: u64 = 60;

/// Launches the interactive TUI rooted at `start_dir` (or current working directory).
pub(crate) fn run(start_dir: Option<PathBuf>) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "interactive TUI requires a terminal (TTY); use `malaka-cli lock`, `malaka-cli unlock`, or `malaka-cli inspect` for non-interactive scripting"
        );
    }

    let dir = match start_dir {
        Some(path) => {
            if !path.is_dir() {
                bail!(
                    "starting path '{}' is not an existing directory",
                    path.display()
                );
            }
            path
        }
        None => std::env::current_dir().context("failed to determine current directory")?,
    };

    install_terminal_panic_hook();
    let mut guard = TerminalSession::enter()?;
    let mut state = AppState::new(dir);

    loop {
        state.poll_worker();
        state.on_tick();

        guard
            .terminal
            .draw(|frame| ui::render(frame, &mut state))
            .context("failed to draw TUI frame")?;

        if event::poll(Duration::from_millis(EVENT_POLL_MS))
            .context("terminal event poll failed")?
        {
            match event::read().context("failed to read terminal event")? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if state.handle_key(key) == LoopControl::Quit {
                        break;
                    }
                }
                Event::Mouse(mouse) => {
                    state.handle_mouse(mouse);
                }
                _ => {}
            }
        }
    }

    Ok(())
}

struct TerminalSession {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalSession {
    fn enter() -> anyhow::Result<Self> {
        enable_raw_mode().context("failed to enable terminal raw mode")?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture) {
            let _ = disable_raw_mode();
            return Err(err).context("failed to enter alternate terminal screen");
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(term) => term,
            Err(err) => {
                let mut out = io::stdout();
                let _ = execute!(out, LeaveAlternateScreen, DisableMouseCapture);
                let _ = disable_raw_mode();
                return Err(err).context("failed to initialize ratatui terminal");
            }
        };
        Ok(Self { terminal })
    }
}

fn install_terminal_panic_hook() {
    use std::sync::Once;
    static HOOK_ONCE: Once = Once::new();
    HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = disable_raw_mode();
            let mut stdout = io::stdout();
            let _ = execute!(stdout, LeaveAlternateScreen, DisableMouseCapture);
            prev(info);
        }));
    });
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            LeaveAlternateScreen,
            DisableMouseCapture
        );
        let _ = self.terminal.show_cursor();
    }
}
