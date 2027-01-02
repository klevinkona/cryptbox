#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PKG_NAME="cryptbox"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH_LABEL="x64" ;;
  aarch64) ARCH_LABEL="arm64" ;;
  *) ARCH_LABEL="$ARCH" ;;
esac
STAGE_NAME="${PKG_NAME}-${VERSION}-linux-${ARCH_LABEL}"
STAGE_DIR="$ROOT_DIR/target/${STAGE_NAME}"
OUT_TGZ="$ROOT_DIR/target/${STAGE_NAME}.tar.gz"

echo "==> Building release binary ($PKG_NAME $VERSION for linux-$ARCH_LABEL)..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/systemd" "$STAGE_DIR/icons/32x32"
install -m 0755 "$ROOT_DIR/target/release/cryptbox" "$STAGE_DIR/bin/cryptbox"
if [[ -x "/usr/local/bin/rclone" ]]; then
  install -m 0755 "/usr/local/bin/rclone" "$STAGE_DIR/bin/rclone"
fi
install -m 0644 "$ROOT_DIR/packaging/cryptbox-daemon.service" "$STAGE_DIR/systemd/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-tray.service" "$STAGE_DIR/systemd/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-relay.service" "$STAGE_DIR/systemd/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.desktop" "$STAGE_DIR/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.svg" "$STAGE_DIR/icons/"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-256.png" "$STAGE_DIR/icons/cryptbox.png"
"$ROOT_DIR/target/release/cryptbox" dump-tray-icons "$STAGE_DIR/icons/32x32"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/"

cat > "$STAGE_DIR/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
sudo install -m 0755 "$HERE/bin/cryptbox" "$PREFIX/bin/cryptbox"
if [[ -x "$HERE/bin/rclone" ]]; then
  sudo mkdir -p /usr/lib/cryptbox
  sudo install -m 0755 "$HERE/bin/rclone" /usr/lib/cryptbox/rclone
fi
mkdir -p "$HOME/.config/systemd/user" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/32x32/apps" "$HOME/.local/share/icons/hicolor/scalable/apps"
cp "$HERE/systemd/"*.service "$HOME/.config/systemd/user/"
cp "$HERE/cryptbox.desktop" "$HOME/.local/share/applications/"
cp "$HERE/icons/cryptbox.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/"
cp "$HERE/icons/32x32/"*.png "$HOME/.local/share/icons/hicolor/32x32/apps/"
systemctl --user daemon-reload || true
echo "Installed CryptBox to $PREFIX/bin/cryptbox"
echo "Enable auto-sync & tray: systemctl --user enable --now cryptbox-daemon.service cryptbox-tray.service"
EOF
chmod 0755 "$STAGE_DIR/install.sh"

tar -C "$ROOT_DIR/target" -czf "$OUT_TGZ" "$STAGE_NAME"
echo "==> Built: $OUT_TGZ"
