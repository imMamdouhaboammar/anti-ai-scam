#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building Rust workspace (anti-ai-scam + anti-ai-scam-daemon)..."
cargo build --release

echo "==> Building Swift macOS Menu Bar & Popup App (AntiAIScamApp)..."
(cd macos/AntiAIScamApp && swift build -c release)

echo ""
echo "Build complete:"
echo "  CLI:    $ROOT_DIR/target/release/anti-ai-scam"
echo "  Daemon: $ROOT_DIR/target/release/anti-ai-scam-daemon"
echo "  UI App: $ROOT_DIR/macos/AntiAIScamApp/.build/release/AntiAIScamApp"
