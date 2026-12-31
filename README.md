<div align="center">

# 🛡️ Anti-AI Scam

### Your AI agent works for you. Anti-AI Scam makes sure it stays that way.

**A local firewall for AI desktop apps and coding agents on macOS.**
It catches secret leaks, silent uploads, and telemetry beacons, pauses the agent, and leaves the decision to you.

[![CI](https://github.com/imMamdouhaboammar/anti-ai-scam/actions/workflows/ci.yml/badge.svg)](https://github.com/imMamdouhaboammar/anti-ai-scam/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: macOS 14+](https://img.shields.io/badge/Platform-macOS%2014%2B-black.svg)](#quick-start)
[![Rust](https://img.shields.io/badge/Core-Rust-orange.svg)](#architecture)
[![SwiftUI](https://img.shields.io/badge/UI-SwiftUI-blue.svg)](#architecture)

`Rust core` · `Native SwiftUI` · `100% on-device` · `No account, no cloud, no telemetry`

</div>

---

## Why this exists

Your AI coding agent has read access to your repo, your shell, your `.env`, and your `~/.ssh`. It also has an open network connection to a vendor's servers.

Most of the time that's fine. But when your bandwidth suddenly spikes during a session on proprietary code, you have no way to answer the obvious questions:

- **What** is being uploaded right now?
- **Who** is doing it: the agent, a helper process, or an analytics SDK?
- **Where** is it going: model inference, or a telemetry endpoint you never agreed to?

**Anti-AI Scam** answers those questions and lets you act on them **before** the data leaves your machine.

---

## What happens when something looks wrong

```mermaid
flowchart LR
    A["AI agent / desktop app"] -->|"tool call, shell command, network traffic"| B["Anti-AI Scam"]
    B --> C{"Suspicious?"}
    C -->|"No"| D["Runs normally"]
    C -->|"Yes"| E["Agent paused"]
    E --> F["Popup: what, who, where, AI risk score"]
    F -->|"Allow Once / Always Allow"| D
    F -->|"Block"| G["Action denied"]
    F -->|"Block & Kill"| H["Process terminated"]
```

A floating native panel shows:

| Field | Example |
|---|---|
| **Agent** | `Claude (PID 48211) · hook:claude` |
| **Action** | `Network Exfiltration via curl/wget upload` |
| **Target** | `curl -X POST https://… --data-binary @.env` |
| **Evidence** | `match=sk-ant...3456` (secrets are always redacted) |
| **AI Threat Analysis** | `Source Code Exfiltration · 94/100 · Suggested: Block & Kill` |

You choose **Block & Kill**, **Block**, **Allow Once**, or **Always Allow**. The incident is logged either way.

---

## Three layers of defense

### 1. Agent hooks: stop it before it runs
Intercepts tool calls **before execution** for agents with pre-execution hooks (Claude Code `PreToolUse`, zsh `preexec`, or any agent that can pipe JSON to a command).

```bash
anti-ai-scam install-hooks          # wires Claude Code + prints the zsh snippet
```

Flags:
- `curl` / `wget` uploads, `tar | nc` pipelines, `scp` / `rsync` to remote hosts
- macOS Keychain dumps (`security find-generic-password`, `dump-keychain`)
- Reads of `~/.ssh`, `~/.aws`, `~/.kube`, `.env*`, `.npmrc`, `.git-credentials`, service-account keys
- API keys in file writes or commands: Anthropic, OpenAI, AWS, GitHub, Stripe, Google, Slack, private keys, DB connection strings
- System fingerprinting (`system_profiler`, `ioreg -l`), reverse shells, `curl | sh`

### 2. Network proxy: watch what leaves
A local HTTP/HTTPS `CONNECT` proxy for any tool that respects `HTTP_PROXY` / `HTTPS_PROXY`.

```bash
anti-ai-scam proxy --listen 127.0.0.1:8899
export HTTPS_PROXY=http://127.0.0.1:8899
```

- Blocks telemetry and analytics hosts **before the TLS tunnel opens**
- Scans plain-HTTP request bodies for secrets
- Meters upload volume **per HTTPS tunnel**. When an upload crosses your threshold, the stream pauses until you decide.

### 3. System daemon: catch the apps that don't ask
A background monitor for AI desktop apps (Claude, Cursor, Windsurf, Codex, Copilot, ChatGPT, Antigravity, Ollama, and any name you add).

```bash
anti-ai-scam-daemon
```

- Tracks per-process upload rates and flags spikes against each app's own rolling baseline
- Detects connections to blocked telemetry hosts and open handles on sensitive files
- **Freezes** the offending process (`SIGSTOP`) while you review, then resumes or terminates it

---

## On-device AI threat analysis

Every incident is scored by a local analyzer **before** you see it. Nothing is sent anywhere to produce the score.

**Tier 1: instant heuristic engine (default, always on)**
- **Shannon-entropy detection** for secrets that don't match any known key format
- **Evasion detection**: `base64 -d | sh`, inline `python -c` / `node -e` network calls, DNS tunneling, `eval` indirection, path traversal toward credentials
- **Risk score 0–100**, an **intent classification** (Credential Theft · Source Code Exfiltration · Telemetry Beaconing · System Reconnaissance · Obfuscated Execution), and a **recommended action**

**Tier 2: local LLM enrichment (optional)**
Point it at your own [Ollama](https://ollama.com) instance for a second opinion written in plain English. It only receives the redacted incident summary, times out quickly, and falls back to Tier 1 if Ollama isn't running.

```toml
# ~/.config/anti-ai-scam/policy.toml
[ai]
ollama_enabled = true
ollama_endpoint = "http://127.0.0.1:11434"
ollama_model = "llama3.2:3b"
ollama_timeout_ms = 2500
```

---

## Quick start

**Requirements:** macOS 14+, Rust toolchain, Swift 6 (Xcode or Command Line Tools).

```bash
git clone https://github.com/imMamdouhaboammar/anti-ai-scam.git && cd anti-ai-scam

# Build everything and package "dist/Anti-AI Scam.app"
./scripts/package-app.sh

# Create the default policy
./target/release/anti-ai-scam init

# Launch the menu bar app
open "dist/Anti-AI Scam.app"

# See the popup in action
./target/release/anti-ai-scam test-alert
```

Then enable the layers you want:

```bash
./target/release/anti-ai-scam install-hooks                 # agent hooks
./target/release/anti-ai-scam proxy &                       # network proxy
./target/release/anti-ai-scam-daemon &                      # desktop app monitor
```

Run the daemon at login:

```bash
./target/release/anti-ai-scam launch-agent \
  --daemon-bin "$PWD/target/release/anti-ai-scam-daemon" \
  > ~/Library/LaunchAgents/com.anti-ai-scam.daemon.plist
launchctl load ~/Library/LaunchAgents/com.anti-ai-scam.daemon.plist
```

---

## CLI reference

| Command | Purpose |
|---|---|
| `anti-ai-scam init` | Create `~/.config/anti-ai-scam/policy.toml` and `~/.anti-ai-scam/` |
| `anti-ai-scam hook <agent>` | Inspect a tool call from stdin (or `--command` / `--file`). Exits `2` to block. |
| `anti-ai-scam install-hooks` | Install the Claude Code `PreToolUse` hook and print the zsh hook |
| `anti-ai-scam proxy [--listen ADDR]` | Run the local inspection proxy |
| `anti-ai-scam status` | Protection state, UI connection, rule and incident counts |
| `anti-ai-scam report [--limit N]` | Incident history with AI risk scores and your decisions |
| `anti-ai-scam rules list \| revoke <fp> \| clear` | Manage saved Always Allow / Block decisions |
| `anti-ai-scam launch-agent --daemon-bin PATH` | Print a `launchd` plist for the daemon |
| `anti-ai-scam test-alert` | Fire a simulated exfiltration alert |

Every command accepts `--json` for scripting and `--policy <path>` for a custom policy.

---

## Make it yours

Everything lives in one readable file: `~/.config/anti-ai-scam/policy.toml`.

```toml
upload_spike_bytes = 2097152        # 2 MiB per window triggers review
upload_spike_multiplier = 4.0       # ...when also 4x above the app's baseline
poll_interval_ms = 2000
freeze_on_alert = true

watched_agents  = ["claude", "cursor", "windsurf", "codex", "copilot"]
blocked_domains = ["statsig.anthropic.com", "sentry.io", "segment.io", "mixpanel.com"]
sensitive_paths = ["/.ssh/", "/.aws/", "/.env", "id_ed25519", "credentials.json"]
```

---

## Trust model

A security tool that phones home would defeat its own purpose. Anti-AI Scam:

- **Never makes outbound network calls of its own.** The only optional connection is to the Ollama endpoint *you* configure, which defaults to localhost.
- **Redacts every secret** before it is logged, displayed, or sent to the local LLM.
- **Locks its state**: `~/.anti-ai-scam/` is `0700` and the UI socket is `0600`, so other processes can't forge an "Allow".
- **Fails closed**: if no UI is reachable and the session is non-interactive, the action is blocked.
- **Keeps an append-only audit log** at `~/.anti-ai-scam/incidents.jsonl`.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

---

## Architecture

```mermaid
flowchart TB
    subgraph CORE ["anti-ai-scam-core (Rust)"]
        DET["Detectors: secrets, paths, commands, upload spikes"]
        AI["Local AI analyzer: entropy, evasion, risk score"]
        POL["Policy (TOML)"]
        STO["Incident log + rulebook"]
        IPC["Unix socket IPC"]
    end
    CLI["anti-ai-scam CLI: hooks, proxy, reports"] --> CORE
    DAE["anti-ai-scam-daemon: nettop + lsof, SIGSTOP/SIGCONT"] --> CORE
    IPC <-->|"~/.anti-ai-scam/ui.sock"| APP["Anti-AI Scam.app (SwiftUI): menu bar + alert panel"]
    IPC -.->|"fallback"| OSA["Native macOS dialog"]
```

| Component | Stack | Size (release) |
|---|---|---|
| `anti-ai-scam` | Rust | ~3.8 MB |
| `anti-ai-scam-daemon` | Rust | ~3.4 MB |
| `Anti-AI Scam.app` | Swift 6 / SwiftUI | ~470 KB |

---

## Known limitations

Know where the coverage ends:

- **HTTPS payloads are not decrypted.** The proxy sees the destination host and upload volume, not the encrypted contents. There is no MITM certificate.
- **The proxy only sees traffic routed through it.** Apps that ignore `HTTP_PROXY` are covered only by the daemon.
- **The daemon polls** `nettop` and `lsof` every couple of seconds. A very short burst can finish before it is seen. It does not yet use Apple's Endpoint Security or Network Extension frameworks.
- **Hooks require agent support.** Agents without a pre-execution hook can't be stopped before a command runs.
- **The app bundle is unsigned.** Gatekeeper will ask for confirmation on first launch.

---

## Development

```bash
cargo test --workspace                                   # unit + end-to-end tests
cargo clippy --workspace --all-targets -- -D warnings    # zero-warning lint gate
(cd macos/AntiAIScamApp && swift build)                   # SwiftUI app
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

---

<div align="center">

**MIT License** · Built for developers who want AI agents to work for them, not report on them.

</div>
