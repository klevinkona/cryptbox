#!/usr/bin/env sh
set -eu

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
OS_NAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
STAGE_NAME="cryptbox-${VERSION}-${OS_NAME}-${ARCH}"
STAGE_DIR="$ROOT_DIR/target/${STAGE_NAME}"
OUT_TGZ="$ROOT_DIR/target/${STAGE_NAME}.tar.gz"

echo "==> Building CryptBox $VERSION for $OS_NAME ($ARCH)..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/icons/32x32"
install -m 0755 "$ROOT_DIR/target/release/cryptbox" "$STAGE_DIR/bin/cryptbox"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.desktop" "$STAGE_DIR/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.svg" "$STAGE_DIR/icons/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-256.png" "$STAGE_DIR/icons/cryptbox.png"
"$ROOT_DIR/target/release/cryptbox" dump-tray-icons "$STAGE_DIR/icons/32x32"

tar -C "$ROOT_DIR/target" -czf "$OUT_TGZ" "$STAGE_NAME"
echo "==> Built: $OUT_TGZ"
