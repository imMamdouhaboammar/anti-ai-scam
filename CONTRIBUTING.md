# Contributing to NOPE

Contributions are welcome. Keep changes minimal, tested, and strictly local-first.

## Prerequisites

- macOS 14+
- Rust stable toolchain (`rustc`, `cargo`, `clippy`)
- Swift 6 (Xcode or Command Line Tools)

## Workflow

1. Fork and create a feature branch.
2. Make your change.
3. Run the verification suite before opening a PR:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
(cd macos/NopeApp && swift build)
```

4. Ensure new detection rules include both positive (flagged) and negative (benign allowed) test cases.
5. Never commit real secrets, API keys, or local state directories.

## Project Layout

- `crates/nope-core/` — Detectors, local AI threat analyzer, TOML policy, incident store, Unix socket IPC.
- `crates/nope-daemon/` — macOS `nettop`/`lsof` monitor and `SIGSTOP`/`SIGCONT`/`SIGTERM` guard.
- `crates/nope-cli/` — `nope` CLI, hook engine, local HTTP/HTTPS proxy, rule management, reporting.
- `macos/NopeApp/` — Native SwiftUI menu bar app and floating alert popup.
- `scripts/package-app.sh` — Release build and `dist/NOPE.app` bundler.
