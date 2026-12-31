# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/imMamdouhaboammar/anti-ai-scam/security/advisories/new) instead of opening a public issue.

Include:
- A concise description of the issue and its potential impact.
- Minimal reproduction steps or a proof of concept.
- Your macOS version, Rust version, and Swift version.

## Security Guarantees

- **Local-only operation:** Anti-AI Scam makes no outbound telemetry or analytics calls. Optional Ollama enrichment defaults to `http://127.0.0.1:11434`.
- **Secret redaction:** Matched credentials are redacted before logging, displaying in the UI, or passing to the local LLM analyzer.
- **IPC isolation:** `~/.anti-ai-scam/` is created with mode `0700` and `ui.sock` is restricted to `0600` to prevent unauthorized local processes from forging approvals.
- **Fail-closed defaults:** When no interactive UI is reachable and `ANTI_AI_SCAM_NONINTERACTIVE=1`, suspicious actions are blocked.

## Out of Scope

- Decryption of TLS/HTTPS payloads (by design, no root MITM certificate is installed).
- Bypasses by a local process already running with full root privileges.
