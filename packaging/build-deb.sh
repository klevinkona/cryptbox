#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PKG_NAME="cryptbox"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
ARCH="$(dpkg --print-architecture)"
STAGE_DIR="$ROOT_DIR/target/deb-stage/${PKG_NAME}_${VERSION}_${ARCH}"
OUT_DEB="$ROOT_DIR/target/${PKG_NAME}_${VERSION}_${ARCH}.deb"

echo "==> Building release binary ($PKG_NAME $VERSION for $ARCH)..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

echo "==> Regenerating app icons from release binary..."
"$ROOT_DIR/target/release/cryptbox" dump-app-icons "$ROOT_DIR/packaging"

echo "==> Staging Debian package tree..."
rm -rf "$STAGE_DIR"
mkdir -p \
  "$STAGE_DIR/DEBIAN" \
  "$STAGE_DIR/usr/bin" \
  "$STAGE_DIR/usr/lib/cryptbox" \
  "$STAGE_DIR/usr/lib/systemd/user" \
  "$STAGE_DIR/usr/share/applications" \
  "$STAGE_DIR/etc/xdg/autostart" \
  "$STAGE_DIR/usr/share/pixmaps" \
  "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps" \
  "$STAGE_DIR/usr/share/nautilus-python/extensions" \
  "$STAGE_DIR/usr/share/doc/$PKG_NAME"

for sz in 16 24 32 48 64 128 256 512; do
  mkdir -p "$STAGE_DIR/usr/share/icons/hicolor/${sz}x${sz}/apps"
  if command -v magick >/dev/null 2>&1; then
    magick "$ROOT_DIR/packaging/cryptbox-512.png" -resize "${sz}x${sz}" \
      "$STAGE_DIR/usr/share/icons/hicolor/${sz}x${sz}/apps/cryptbox.png"
  elif [[ "$sz" == "256" ]]; then
    install -m 0644 "$ROOT_DIR/packaging/cryptbox-256.png" "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps/cryptbox.png"
  elif [[ "$sz" == "512" ]]; then
    install -m 0644 "$ROOT_DIR/packaging/cryptbox-512.png" "$STAGE_DIR/usr/share/icons/hicolor/512x512/apps/cryptbox.png"
  elif [[ "$sz" == "64" ]]; then
    install -m 0644 "$ROOT_DIR/packaging/cryptbox-64.png" "$STAGE_DIR/usr/share/icons/hicolor/64x64/apps/cryptbox.png"
  fi
done

install -m 0755 "$ROOT_DIR/target/release/cryptbox" "$STAGE_DIR/usr/bin/cryptbox"
BUNDLED_RCLONE=0
if [[ -x "/usr/local/bin/rclone" ]]; then
  echo "==> Bundling modern rclone (/usr/local/bin/rclone) at /usr/lib/cryptbox/rclone..."
  install -m 0755 "/usr/local/bin/rclone" "$STAGE_DIR/usr/lib/cryptbox/rclone"
  BUNDLED_RCLONE=1
fi
install -m 0644 "$ROOT_DIR/packaging/cryptbox-daemon.service" "$STAGE_DIR/usr/lib/systemd/user/cryptbox-daemon.service"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-tray.service" "$STAGE_DIR/usr/lib/systemd/user/cryptbox-tray.service"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-relay.service" "$STAGE_DIR/usr/lib/systemd/user/cryptbox-relay.service"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.desktop" "$STAGE_DIR/usr/share/applications/cryptbox.desktop"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-tray.desktop" "$STAGE_DIR/etc/xdg/autostart/cryptbox-tray.desktop"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.svg" "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/cryptbox.svg"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-256.png" "$STAGE_DIR/usr/share/pixmaps/cryptbox.png"
install -m 0644 "$ROOT_DIR/packaging/cryptbox_nautilus.py" "$STAGE_DIR/usr/share/nautilus-python/extensions/cryptbox_nautilus.py"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/usr/share/doc/$PKG_NAME/README.md"

# Export crisp state-specific tray icons into hicolor theme sizes (16..48px) for GNOME/panels
"$ROOT_DIR/target/release/cryptbox" dump-tray-icons "$STAGE_DIR/usr/share/icons/hicolor/32x32/apps"
chmod 0644 "$STAGE_DIR/usr/share/icons/hicolor/32x32/apps"/cryptbox-tray-*.png
if command -v magick >/dev/null 2>&1; then
  for tsz in 16 22 24 48; do
    mkdir -p "$STAGE_DIR/usr/share/icons/hicolor/${tsz}x${tsz}/apps"
    for f in "$STAGE_DIR/usr/share/icons/hicolor/32x32/apps"/cryptbox-tray-*.png; do
      bn="$(basename "$f")"
      magick "$f" -resize "${tsz}x${tsz}" "$STAGE_DIR/usr/share/icons/hicolor/${tsz}x${tsz}/apps/$bn"
      chmod 0644 "$STAGE_DIR/usr/share/icons/hicolor/${tsz}x${tsz}/apps/$bn"
    done
  done
fi

INSTALLED_SIZE="$(du -sk "$STAGE_DIR" | awk '{print $1}')"

if [[ "$BUNDLED_RCLONE" -eq 1 ]]; then
  DEB_DEPENDS="libc6, libgl1, libx11-6, libwayland-client0, libxkbcommon0"
  DEB_RECOMMENDS="rclone, libnotify-bin, xdg-utils, libsecret-tools, gnome-shell-extension-appindicator, python3-nautilus"
else
  DEB_DEPENDS="rclone, libc6, libgl1, libx11-6, libwayland-client0, libxkbcommon0"
  DEB_RECOMMENDS="libnotify-bin, xdg-utils, libsecret-tools, gnome-shell-extension-appindicator, python3-nautilus"
fi

cat > "$STAGE_DIR/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: ${DEB_DEPENDS}
Recommends: ${DEB_RECOMMENDS}
Maintainer: CryptBox Developers <dev@cryptbox.local>
Description: Open-source encrypted multi-account cloud storage powered by rclone
 CryptBox pools multiple cloud storage accounts (such as MEGA, Google Drive,
 pCloud, WebDAV, S3, or local NAS mounts) into a single client-side encrypted
 vault using rclone union + crypt + bisync. Includes a desktop GUI, Linux
 system tray indicator, CLI, systemd user daemon, and Argon2id+AES-256-GCM
 encrypted profile bundles for painless multi-device pairing.
EOF

cat > "$STAGE_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
echo ""
echo "CryptBox installed! Quick start:"
echo "  1. Launch 'CryptBox' from your application menu (or run: cryptbox init)"
echo "  2. Enable the background sync daemon & tray for your user:"
echo "       systemctl --user daemon-reload"
echo "       systemctl --user enable --now cryptbox-daemon.service cryptbox-tray.service"
echo "  3. On GNOME, make sure AppIndicator top-bar tray support is enabled:"
echo "       gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com"
echo ""
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/postinst"

cat > "$STAGE_DIR/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl --user stop cryptbox-tray.service cryptbox-daemon.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/prerm"

echo "==> Building .deb package..."
dpkg-deb --root-owner-group --build "$STAGE_DIR" "$OUT_DEB"
echo "==> Built: $OUT_DEB"
