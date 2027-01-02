# Changelog

All notable changes to NOPE are documented here.

## [0.2.1] - 2027-01-02

### Changed
- Renamed the tool codename, crates (`nope-core`, `nope-daemon`, `nope-cli`), CLI binary (`nope`), daemon (`nope-daemon`), Swift app (`NOPE.app` / `NopeApp`), config/state paths (`~/.config/nope`, `~/.nope`), env vars (`NOPE_*`), `pf` anchor (`com.nope`), and `launchd` label (`com.nope.daemon`) from `anti-ai-scam` to `NOPE`.
- Added `--universal` and `--zip` packaging options and GitHub Actions release workflow (`.github/workflows/release.yml`) for Homebrew Cask distribution.

## [0.2.0] - 2027-01-01

### Added
- **30-minute timed allow (`AllowFor30Min`)**: Added a temporary 30-minute allow decision persisted per incident fingerprint in `~/.anti-ai-scam/rules.json` with automatic expiry, backwards-compatible rulebook loading, and `anti-ai-scam rules list|revoke` support.
- **macOS Alert UI**: Added `Allow 30m` button to `AntiAIScamApp` floating alert panel and `Allow 30 min` option to the native `osascript` fallback dialog.
- **macOS Kernel-Mode & PF Firewall**: Real-time Apple Endpoint Security (`eslogger`) stream support in `anti-ai-scam-daemon --kernel-mode` and macOS Packet Filter (`pf`) telemetry block anchor commands (`anti-ai-scam pf generate|apply|clear|status`).

## [0.1.0] - 2026-12-31

### Added
- **Core engine (`anti-ai-scam-core`)**: Secret scanning with redaction, sensitive path detection, shell exfiltration rules, per-PID upload-spike tracking, TOML policy config, append-only JSONL audit log, and Unix socket IPC (`0700` dir / `0600` socket).
- **On-device AI threat analyzer**: Tier-1 Shannon-entropy secret detection, evasion pattern checks, 0–100 risk scoring, intent classification, and optional Tier-2 local Ollama enrichment.
- **macOS daemon (`anti-ai-scam-daemon`)**: Watches AI desktop processes via `nettop`/`lsof`, freezes offending processes with `SIGSTOP` during review, handles `SIGINT`/`SIGTERM` cleanly, and tracks `daemon.pid`.
- **CLI & hooks (`anti-ai-scam`)**: Pre-execution hook gate (`hook`, `install-hooks`), local HTTP/HTTPS `CONNECT` inspection proxy (`proxy`), rule management (`rules list|revoke|clear`), `status`, `report`, `launch-agent`, and `test-alert`.
- **Native macOS UI (`Anti-AI Scam.app`)**: SwiftUI menu bar app with Pause/Resume toggle, incident history, floating alert popup with AI Risk Gauge, and `osascript` fallback dialog.
- **Packaging**: `scripts/package-app.sh` builds release binaries and packages `dist/Anti-AI Scam.app`.
