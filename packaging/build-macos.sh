#!/usr/bin/env bash
set -euo pipefail

# Builds a macOS CryptBox.app bundle and optional .dmg installer (must be run on macOS).
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
ARCH="$(uname -m)"
APP_DIR="$ROOT_DIR/target/macos-stage/CryptBox.app"
OUT_DMG="$ROOT_DIR/target/CryptBox-${VERSION}-macos-${ARCH}.dmg"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: packaging/build-macos.sh must be run on macOS (Darwin)." >&2
  exit 1
fi

echo "==> Building CryptBox ${VERSION} for macOS (${ARCH})..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$ROOT_DIR/target/release/cryptbox" "$APP_DIR/Contents/MacOS/cryptbox"
cp "$ROOT_DIR/packaging/cryptbox-512.png" "$APP_DIR/Contents/Resources/cryptbox.png"

if command -v rclone >/dev/null 2>&1; then
  cp "$(command -v rclone)" "$APP_DIR/Contents/MacOS/rclone"
fi

VER_OUT="$("$APP_DIR/Contents/MacOS/cryptbox" --version)"
echo "Smoke check macOS binary: $VER_OUT"
if [[ "$VER_OUT" != *"$VERSION"* ]]; then
  echo "Error: expected version $VERSION in '$VER_OUT'" >&2
  exit 1
fi
if [[ -x "$APP_DIR/Contents/MacOS/rclone" ]]; then
  "$APP_DIR/Contents/MacOS/rclone" version >/dev/null
fi

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>CryptBox</string>
  <key>CFBundleDisplayName</key><string>CryptBox</string>
  <key>CFBundleIdentifier</key><string>com.cryptbox.app</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleExecutable</key><string>cryptbox</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

echo "==> Creating DMG: $OUT_DMG"
rm -f "$OUT_DMG"
hdiutil create -volname "CryptBox ${VERSION}" -srcfolder "$APP_DIR" -ov -format UDZO "$OUT_DMG"
hdiutil verify "$OUT_DMG"
echo "==> Built: $OUT_DMG"
