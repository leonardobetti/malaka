//! Native GPUI desktop application crate for Malaka.
//!
//! Exposes the headless UI state machine in [`state`] for thorough unit testing
//! alongside [`run_app`] for launching the desktop window.

mod app;
mod input;
pub mod state;
mod theme;
mod views;
mod worker;

pub use app::run_app;
