#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/dist/NOPE.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"

UNIVERSAL=false
CREATE_ZIP=false
for arg in "$@"; do
    case "$arg" in
        --universal) UNIVERSAL=true ;;
        --zip) CREATE_ZIP=true ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Usage: $0 [--universal] [--zip]" >&2
            exit 1
            ;;
    esac
done

cd "$ROOT_DIR"

VERSION="$(awk -F'"' '/^version = / { print $2; exit }' "$ROOT_DIR/Cargo.toml")"
if [[ -z "$VERSION" ]]; then
    echo "Failed to read version from Cargo.toml" >&2
    exit 1
fi

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

if [[ "$UNIVERSAL" == true ]]; then
    echo "==> Building universal release binaries (arm64 + x86_64)..."
    cargo build --release --target aarch64-apple-darwin
    cargo build --release --target x86_64-apple-darwin

    lipo -create \
        "$ROOT_DIR/target/aarch64-apple-darwin/release/nope" \
        "$ROOT_DIR/target/x86_64-apple-darwin/release/nope" \
        -output "$MACOS_DIR/nope"
    lipo -create \
        "$ROOT_DIR/target/aarch64-apple-darwin/release/nope-daemon" \
        "$ROOT_DIR/target/x86_64-apple-darwin/release/nope-daemon" \
        -output "$MACOS_DIR/nope-daemon"

    (cd macos/NopeApp && swift build -c release --arch arm64 --arch x86_64)
    SWIFT_BIN="$(cd macos/NopeApp && swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/NopeApp"
    cp "$SWIFT_BIN" "$MACOS_DIR/NopeApp"
else
    echo "==> Building release binaries (Rust + Swift)..."
    cargo build --release
    (cd macos/NopeApp && swift build -c release)

    cp "$ROOT_DIR/macos/NopeApp/.build/release/NopeApp" "$MACOS_DIR/NopeApp"
    cp "$ROOT_DIR/target/release/nope" "$MACOS_DIR/nope"
    cp "$ROOT_DIR/target/release/nope-daemon" "$MACOS_DIR/nope-daemon"
fi

chmod +x "$MACOS_DIR/NopeApp" "$MACOS_DIR/nope" "$MACOS_DIR/nope-daemon"

if [[ -f "$ROOT_DIR/assets/AppIcon.icns" ]]; then
    cp "$ROOT_DIR/assets/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
fi

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>NOPE</string>
    <key>CFBundleDisplayName</key>
    <string>NOPE</string>
    <key>CFBundleIdentifier</key>
    <string>com.nope.macos</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>NopeApp</string>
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
echo "Packaged macOS bundle successfully (v${VERSION}):"
echo "  $APP_DIR"

if [[ "$CREATE_ZIP" == true ]]; then
    ZIP_NAME="nope-v${VERSION}-macos.zip"
    ZIP_PATH="$ROOT_DIR/dist/$ZIP_NAME"
    rm -f "$ZIP_PATH" "${ZIP_PATH}.sha256"
    ditto -c -k --sequesterRsrc --keepParent "$APP_DIR" "$ZIP_PATH"
    (cd "$ROOT_DIR/dist" && shasum -a 256 "$ZIP_NAME" > "${ZIP_NAME}.sha256")
    echo "  $ZIP_PATH"
    echo "  ${ZIP_PATH}.sha256"
    cat "${ZIP_PATH}.sha256"
else
    echo "Run with: open \"$APP_DIR\""
fi
