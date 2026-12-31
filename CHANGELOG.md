# Changelog

All notable changes to Anti-AI Scam are documented here.

## [0.1.0] - 2026-12-31

### Added
- **Core engine (`anti-ai-scam-core`)**: Secret scanning with redaction, sensitive path detection, shell exfiltration rules, per-PID upload-spike tracking, TOML policy config, append-only JSONL audit log, and Unix socket IPC (`0700` dir / `0600` socket).
- **On-device AI threat analyzer**: Tier-1 Shannon-entropy secret detection, evasion pattern checks, 0–100 risk scoring, intent classification, and optional Tier-2 local Ollama enrichment.
- **macOS daemon (`anti-ai-scam-daemon`)**: Watches AI desktop processes via `nettop`/`lsof`, freezes offending processes with `SIGSTOP` during review, handles `SIGINT`/`SIGTERM` cleanly, and tracks `daemon.pid`.
- **CLI & hooks (`anti-ai-scam`)**: Pre-execution hook gate (`hook`, `install-hooks`), local HTTP/HTTPS `CONNECT` inspection proxy (`proxy`), rule management (`rules list|revoke|clear`), `status`, `report`, `launch-agent`, and `test-alert`.
- **Native macOS UI (`Anti-AI Scam.app`)**: SwiftUI menu bar app with Pause/Resume toggle, incident history, floating alert popup with AI Risk Gauge, and `osascript` fallback dialog.
- **Packaging**: `scripts/package-app.sh` builds release binaries and packages `dist/Anti-AI Scam.app`.
