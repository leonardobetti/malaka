# AGENTS.md

This repository uses the **pstack** and **beautiful-rust** skill bundles (enabled via `.agents/plugins.json`).

## Workflow Defaults

- Follow `poteto-mode` principles and playbooks for planning, architecture, implementation, and verification.
- Before non-trivial code changes, settle data shapes and module boundaries (`architect`) and keep work sequenced into verifiable units (`principle-sequence-verifiable-units`).
- Verify changes against real behavior (`principle-prove-it-works`), not proxies.
- Follow `beautiful-rust` (`rust-best-practices`, `rust-review`) for all Rust code, error types, ownership, and clippy lints (`clippy.toml` + `[workspace.lints]`).

## Security Defaults

- `#[forbid(unsafe_code)]` in `malaka-core` and `malaka-cli`.
- Wrap all keys, passphrases, and plaintext buffers in `zeroize::Zeroizing<T>` so secrets are wiped on drop.
- Never log, format, or include passphrases, raw keys, or plaintext bytes in errors or panics.
- Never add networking, telemetry, or non-audited crypto crates (`cargo deny` enforces zero network crates).

## Cargo Cache Hygiene

- Keep `[profile.dev] debug = "line-tables-only"` (or `debug = 0` for dependencies) to prevent multi-GB debug symbols in `target/`.
- Run `cargo sweep --time 7` (or `cargo clean` after completing a phase milestone or switching crates/targets) so `target/` never grows unchecked.
- Never commit `target/` or temporary `.mlk` test artifacts.
