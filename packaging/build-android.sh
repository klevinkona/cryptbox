#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep -m1 '^version' "$ROOT_DIR/Cargo.toml" | sed -E 's/version *= *"([^"]+)"/\1/')"
RCLONE_VER="v1.73.5"
RCLONE_SRC_SHA256="e52541bc238dd434a0335f467697d7d9575529698a74aab534ad39b8649f8a49"
SDK_DIR="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/root/Android/Sdk}}"
if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
  NDK_DIR="$ANDROID_NDK_HOME"
elif [[ -n "${ANDROID_NDK_LATEST_HOME:-}" ]]; then
  NDK_DIR="$ANDROID_NDK_LATEST_HOME"
else
  NDK_LATEST="$(ls -1 "$SDK_DIR/ndk" 2>/dev/null | sort -V | tail -n1 || true)"
  NDK_DIR="$SDK_DIR/ndk/$NDK_LATEST"
fi
NDK_BIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"

if [[ -d "$SDK_DIR/build-tools/35.0.0" ]]; then
  BT_DIR="$SDK_DIR/build-tools/35.0.0"
else
  BT_LATEST="$(ls -1 "$SDK_DIR/build-tools" 2>/dev/null | sort -V | tail -n1 || true)"
  BT_DIR="$SDK_DIR/build-tools/$BT_LATEST"
fi

if [[ -f "$SDK_DIR/platforms/android-35/android.jar" ]]; then
  ANDROID_JAR="$SDK_DIR/platforms/android-35/android.jar"
else
  PLAT_LATEST="$(ls -1 "$SDK_DIR/platforms" 2>/dev/null | sort -V | tail -n1 || true)"
  ANDROID_JAR="$SDK_DIR/platforms/$PLAT_LATEST/android.jar"
fi

CC_ARM64="$NDK_BIN/aarch64-linux-android24-clang"
STRIP_BIN="$NDK_BIN/llvm-strip"
AR_BIN="$NDK_BIN/llvm-ar"

DL_DIR="$ROOT_DIR/target/downloads"
RCLONE_TGZ="$DL_DIR/rclone-${RCLONE_VER}.tar.gz"
RCLONE_SRC="$DL_DIR/rclone-${RCLONE_VER#v}"
BUILD_DIR="$ROOT_DIR/target/android-build"
JNI_TARGET="$ROOT_DIR/target/android-jni"
KEYSTORE="${ANDROID_KEYSTORE:-$ROOT_DIR/packaging/cryptbox-android.keystore}"
KS_PASS="${ANDROID_KEYSTORE_PASS:-cryptbox123}"
KS_ALIAS="${ANDROID_KEY_ALIAS:-cryptbox}"
OUT_APK="$ROOT_DIR/target/CryptBox-${VERSION}-android-arm64.apk"

mkdir -p "$DL_DIR" "$BUILD_DIR"

echo "==> 1/5 Building Rust JNI bridge (libcryptbox_jni.so for aarch64-linux-android)..."
CARGO_TARGET_DIR="$JNI_TARGET" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_ARM64" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$AR_BIN" \
CC_aarch64_linux_android="$CC_ARM64" \
AR_aarch64_linux_android="$AR_BIN" \
RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo build --release --target aarch64-linux-android \
    --manifest-path "$ROOT_DIR/android/jni-bridge/Cargo.toml"

echo "==> 2/5 Building native Android librclone.so (${RCLONE_VER})..."
if [[ ! -f "$BUILD_DIR/librclone.so" ]]; then
  if [[ ! -f "$RCLONE_TGZ" ]]; then
    curl -fL --connect-timeout 15 --max-time 120 --retry 3 "https://github.com/rclone/rclone/archive/refs/tags/${RCLONE_VER}.tar.gz" -o "$RCLONE_TGZ"
  fi
  echo "${RCLONE_SRC_SHA256}  ${RCLONE_TGZ}" | sha256sum -c -
  if [[ ! -f "$RCLONE_SRC/go.mod" ]]; then
    rm -rf "$RCLONE_SRC"
    tar -xzf "$RCLONE_TGZ" -C "$DL_DIR"
  fi
  (
    cd "$RCLONE_SRC"
    GOOS=android GOARCH=arm64 CGO_ENABLED=1 \
      CC="$CC_ARM64" \
      CGO_LDFLAGS="-Wl,-z,max-page-size=16384" \
      go build -trimpath -ldflags="-s -w" -o "$BUILD_DIR/librclone.so" .
  )
fi

echo "==> 3/5 Compiling Android resources & Java sources..."
rm -rf "$BUILD_DIR/apk-work"
mkdir -p "$BUILD_DIR/apk-work/compiled-res" "$BUILD_DIR/apk-work/gen" "$BUILD_DIR/apk-work/classes" "$BUILD_DIR/apk-work/dex" "$BUILD_DIR/apk-work/pkg/lib/arm64-v8a"

"$BT_DIR/aapt2" compile --dir "$ROOT_DIR/android/app/res" -o "$BUILD_DIR/apk-work/res.zip"
"$BT_DIR/aapt2" link \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT_DIR/android/app/AndroidManifest.xml" \
  --java "$BUILD_DIR/apk-work/gen" \
  -o "$BUILD_DIR/apk-work/unsigned-base.apk" \
  "$BUILD_DIR/apk-work/res.zip"

mapfile -t JAVA_FILES < <(find "$ROOT_DIR/android/app/src" "$BUILD_DIR/apk-work/gen" -name '*.java')
javac --release 11 -cp "$ANDROID_JAR" -d "$BUILD_DIR/apk-work/classes" "${JAVA_FILES[@]}"

mapfile -t CLASS_FILES < <(find "$BUILD_DIR/apk-work/classes" -name '*.class')
"$BT_DIR/d8" --lib "$ANDROID_JAR" --min-api 24 --output "$BUILD_DIR/apk-work/dex" "${CLASS_FILES[@]}"

echo "==> 4/5 Packaging native libraries & aligning APK..."
cp "$BUILD_DIR/apk-work/unsigned-base.apk" "$BUILD_DIR/apk-work/unaligned.apk"
cp "$JNI_TARGET/aarch64-linux-android/release/libcryptbox_jni.so" "$BUILD_DIR/apk-work/pkg/lib/arm64-v8a/libcryptbox_jni.so"
cp "$BUILD_DIR/librclone.so" "$BUILD_DIR/apk-work/pkg/lib/arm64-v8a/librclone.so"
"$STRIP_BIN" --strip-unneeded "$BUILD_DIR/apk-work/pkg/lib/arm64-v8a/libcryptbox_jni.so" || true
"$STRIP_BIN" --strip-unneeded "$BUILD_DIR/apk-work/pkg/lib/arm64-v8a/librclone.so" || true

(cd "$BUILD_DIR/apk-work/dex" && zip -q -u "$BUILD_DIR/apk-work/unaligned.apk" classes.dex)
(cd "$BUILD_DIR/apk-work/pkg" && zip -q -u -0 "$BUILD_DIR/apk-work/unaligned.apk" lib/arm64-v8a/libcryptbox_jni.so lib/arm64-v8a/librclone.so)

"$BT_DIR/zipalign" -f -p 4 "$BUILD_DIR/apk-work/unaligned.apk" "$BUILD_DIR/apk-work/aligned.apk"

echo "==> 5/5 Signing APK..."
if [[ ! -f "$KEYSTORE" ]]; then
  keytool -genkeypair \
    -keystore "$KEYSTORE" \
    -storepass "$KS_PASS" \
    -keypass "$KS_PASS" \
    -alias "$KS_ALIAS" \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=CryptBox, OU=Desktop, O=CryptBox, L=Local, ST=Local, C=US" >/dev/null 2>&1
fi

rm -f "$OUT_APK"
"$BT_DIR/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-pass "pass:$KS_PASS" \
  --key-pass "pass:$KS_PASS" \
  --ks-key-alias "$KS_ALIAS" \
  --out "$OUT_APK" \
  "$BUILD_DIR/apk-work/aligned.apk"

"$BT_DIR/apksigner" verify --verbose --print-certs "$OUT_APK"

echo "==> Built Android APK: $OUT_APK"
