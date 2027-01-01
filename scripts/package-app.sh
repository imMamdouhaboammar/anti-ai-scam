#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/dist/Anti-AI Scam.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"

cd "$ROOT_DIR"

echo "==> Building release binaries (Rust + Swift)..."
cargo build --release
(cd macos/AntiAIScamApp && swift build -c release)

echo "==> Packaging $APP_DIR..."
rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$ROOT_DIR/macos/AntiAIScamApp/.build/release/AntiAIScamApp" "$MACOS_DIR/AntiAIScamApp"
cp "$ROOT_DIR/target/release/anti-ai-scam" "$MACOS_DIR/anti-ai-scam"
cp "$ROOT_DIR/target/release/anti-ai-scam-daemon" "$MACOS_DIR/anti-ai-scam-daemon"
if [[ -f "$ROOT_DIR/assets/AppIcon.icns" ]]; then
    cp "$ROOT_DIR/assets/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
fi

cat > "$APP_DIR/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Anti-AI Scam</string>
    <key>CFBundleDisplayName</key>
    <string>Anti-AI Scam</string>
    <key>CFBundleIdentifier</key>
    <string>com.antiai-scam.macos</string>
    <key>CFBundleVersion</key>
    <string>0.2.0</string>
    <key>CFBundleShortVersionString</key>
    <string>0.2.0</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>AntiAIScamApp</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

echo ""
echo "Packaged macOS bundle successfully:"
echo "  $APP_DIR"
echo "Run with: open \"$APP_DIR\""
