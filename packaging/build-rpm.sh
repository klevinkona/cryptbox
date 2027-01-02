#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PKG_NAME="cryptbox"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
ARCH="$(uname -m)"
RPM_TOP="$ROOT_DIR/target/rpmbuild"
STAGE_DIR="$RPM_TOP/STAGE"
OUT_RPM="$ROOT_DIR/target/${PKG_NAME}-${VERSION}-1.${ARCH}.rpm"

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "error: rpmbuild not found (install 'rpm' / 'rpm-build')" >&2
  exit 1
fi

echo "==> Building release binary ($PKG_NAME $VERSION for $ARCH)..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

echo "==> Regenerating app & tray icons..."
"$ROOT_DIR/target/release/cryptbox" dump-app-icons "$ROOT_DIR/packaging"

rm -rf "$RPM_TOP"
mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$STAGE_DIR"

mkdir -p \
  "$STAGE_DIR/usr/bin" \
  "$STAGE_DIR/usr/lib/cryptbox" \
  "$STAGE_DIR/usr/lib/systemd/user" \
  "$STAGE_DIR/usr/share/applications" \
  "$STAGE_DIR/etc/xdg/autostart" \
  "$STAGE_DIR/usr/share/pixmaps" \
  "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps" \
  "$STAGE_DIR/usr/share/icons/hicolor/64x64/apps" \
  "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps" \
  "$STAGE_DIR/usr/share/icons/hicolor/512x512/apps" \
  "$STAGE_DIR/usr/share/icons/hicolor/32x32/apps" \
  "$STAGE_DIR/usr/share/nautilus-python/extensions" \
  "$STAGE_DIR/usr/share/doc/$PKG_NAME"

install -m 0755 "$ROOT_DIR/target/release/cryptbox" "$STAGE_DIR/usr/bin/cryptbox"
if [[ -x "/usr/local/bin/rclone" ]]; then
  install -m 0755 "/usr/local/bin/rclone" "$STAGE_DIR/usr/lib/cryptbox/rclone"
fi
install -m 0644 "$ROOT_DIR/packaging/cryptbox-daemon.service" "$STAGE_DIR/usr/lib/systemd/user/cryptbox-daemon.service"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-tray.service" "$STAGE_DIR/usr/lib/systemd/user/cryptbox-tray.service"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-relay.service" "$STAGE_DIR/usr/lib/systemd/user/cryptbox-relay.service"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.desktop" "$STAGE_DIR/usr/share/applications/cryptbox.desktop"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-tray.desktop" "$STAGE_DIR/etc/xdg/autostart/cryptbox-tray.desktop"
install -m 0644 "$ROOT_DIR/packaging/cryptbox.svg" "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/cryptbox.svg"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-64.png" "$STAGE_DIR/usr/share/icons/hicolor/64x64/apps/cryptbox.png"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-256.png" "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps/cryptbox.png"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-512.png" "$STAGE_DIR/usr/share/icons/hicolor/512x512/apps/cryptbox.png"
install -m 0644 "$ROOT_DIR/packaging/cryptbox-256.png" "$STAGE_DIR/usr/share/pixmaps/cryptbox.png"
install -m 0644 "$ROOT_DIR/packaging/cryptbox_nautilus.py" "$STAGE_DIR/usr/share/nautilus-python/extensions/cryptbox_nautilus.py"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/usr/share/doc/$PKG_NAME/README.md"
"$ROOT_DIR/target/release/cryptbox" dump-tray-icons "$STAGE_DIR/usr/share/icons/hicolor/32x32/apps"
chmod 0644 "$STAGE_DIR/usr/share/icons/hicolor/32x32/apps"/cryptbox-tray-*.png

SPEC_FILE="$RPM_TOP/SPECS/${PKG_NAME}.spec"
cat > "$SPEC_FILE" <<EOF
Name:           ${PKG_NAME}
Version:        ${VERSION}
Release:        1
Summary:        Open-source encrypted multi-account cloud storage powered by rclone
License:        MIT
URL:            https://github.com/klevinkona/cryptbox
AutoReqProv:    no

%description
CryptBox pools multiple cloud storage accounts (MEGA, Google Drive, OneDrive,
Dropbox, pCloud, WebDAV, S3, B2, or local/NAS folders) into a single
client-side encrypted vault using rclone union + crypt + bisync.

%install
mkdir -p %{buildroot}
cp -a "${STAGE_DIR}/." %{buildroot}/

%files
/usr/bin/cryptbox
/usr/lib/cryptbox/rclone
/usr/lib/systemd/user/cryptbox-daemon.service
/usr/lib/systemd/user/cryptbox-tray.service
/usr/lib/systemd/user/cryptbox-relay.service
/usr/share/applications/cryptbox.desktop
/etc/xdg/autostart/cryptbox-tray.desktop
/usr/share/pixmaps/cryptbox.png
/usr/share/icons/hicolor/scalable/apps/cryptbox.svg
/usr/share/icons/hicolor/64x64/apps/cryptbox.png
/usr/share/icons/hicolor/256x256/apps/cryptbox.png
/usr/share/icons/hicolor/512x512/apps/cryptbox.png
/usr/share/icons/hicolor/32x32/apps/cryptbox-tray-*.png
/usr/share/nautilus-python/extensions/cryptbox_nautilus.py
/usr/share/doc/cryptbox/README.md

%post
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF

echo "==> Building .rpm package..."
rpmbuild --define "_topdir $RPM_TOP" -bb "$SPEC_FILE"
BUILT_RPM="$(find "$RPM_TOP/RPMS" -name "*.rpm" | head -n1)"
cp -f "$BUILT_RPM" "$OUT_RPM"
echo "==> Built: $OUT_RPM"
