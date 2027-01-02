#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PKG_NAME="CryptBox"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
RCLONE_VER="v1.73.5"
DL_DIR="$ROOT_DIR/target/downloads"
RCLONE_ZIP="$DL_DIR/rclone-${RCLONE_VER}-windows-amd64.zip"
STAGE_DIR="$ROOT_DIR/target/win-stage/${PKG_NAME}-${VERSION}-windows-x64"
OUT_ZIP="$ROOT_DIR/target/${PKG_NAME}-${VERSION}-windows-x64-portable.zip"
OUT_EXE="$ROOT_DIR/target/${PKG_NAME}-${VERSION}-windows-x64-setup.exe"

mkdir -p "$DL_DIR" "$STAGE_DIR"

echo "==> Cross-compiling cryptbox.exe (x86_64-pc-windows-gnu)..."
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --release --target x86_64-pc-windows-gnu --manifest-path "$ROOT_DIR/Cargo.toml"

if [[ ! -f "$RCLONE_ZIP" ]]; then
  echo "==> Downloading official rclone ${RCLONE_VER} for Windows..."
  curl -fL "https://downloads.rclone.org/${RCLONE_VER}/rclone-${RCLONE_VER}-windows-amd64.zip" -o "$RCLONE_ZIP"
fi

echo "==> Staging Windows portable bundle..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"
cp "$ROOT_DIR/target/x86_64-pc-windows-gnu/release/cryptbox.exe" "$STAGE_DIR/cryptbox.exe"
unzip -j -o "$RCLONE_ZIP" "rclone-${RCLONE_VER}-windows-amd64/rclone.exe" -d "$STAGE_DIR" >/dev/null
cp "$ROOT_DIR/packaging/cryptbox.ico" "$STAGE_DIR/cryptbox.ico"
cp "$ROOT_DIR/README.md" "$STAGE_DIR/README.md"

echo "==> Creating portable zip..."
rm -f "$OUT_ZIP"
(cd "$ROOT_DIR/target/win-stage" && zip -r -9 "$OUT_ZIP" "${PKG_NAME}-${VERSION}-windows-x64") >/dev/null

echo "==> Building NSIS installer..."
rm -f "$OUT_EXE"
makensis \
  -DAPP_VERSION="$VERSION" \
  -DSTAGE_DIR="$STAGE_DIR" \
  -DOUT_EXE="$OUT_EXE" \
  "$ROOT_DIR/packaging/cryptbox.nsi"

echo "==> Built Windows artifacts:"
echo "    $OUT_ZIP"
echo "    $OUT_EXE"
