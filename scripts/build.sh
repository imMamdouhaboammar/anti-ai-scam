#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building Rust workspace (nope + nope-daemon)..."
cargo build --release

echo "==> Building Swift macOS Menu Bar & Popup App (NopeApp)..."
(cd macos/NopeApp && swift build -c release)

echo ""
echo "Build complete:"
echo "  CLI:    $ROOT_DIR/target/release/nope"
echo "  Daemon: $ROOT_DIR/target/release/nope-daemon"
echo "  UI App: $ROOT_DIR/macos/NopeApp/.build/release/NopeApp"
