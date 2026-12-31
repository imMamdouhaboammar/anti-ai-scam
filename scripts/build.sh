#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building Rust workspace (agentward + agentward-daemon)..."
cargo build --release

echo "==> Building Swift macOS Menu Bar & Popup App (AgentWardApp)..."
(cd macos/AgentWardApp && swift build -c release)

echo ""
echo "Build complete:"
echo "  CLI:    $ROOT_DIR/target/release/agentward"
echo "  Daemon: $ROOT_DIR/target/release/agentward-daemon"
echo "  UI App: $ROOT_DIR/macos/AgentWardApp/.build/release/AgentWardApp"
