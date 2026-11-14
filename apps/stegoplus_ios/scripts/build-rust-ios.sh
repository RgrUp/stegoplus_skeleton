#!/usr/bin/env bash
# Build libstegoplus_core.a for iOS and package it as StegoPlusCore.xcframework.
#
# Run on macOS with Xcode and rustup installed:
#   apps/stegoplus_ios/scripts/build-rust-ios.sh
#
# Output: apps/stegoplus_ios/build/StegoPlusCore.xcframework
#   ios-arm64            -> physical iPhone (iPhone 13 = arm64)
#   ios-arm64-simulator  -> Simulator on Apple-silicon Macs
#
# Must match the app's iOS Deployment Target in Xcode (override via env).
set -euo pipefail

: "${IPHONEOS_DEPLOYMENT_TARGET:=16.0}"
export IPHONEOS_DEPLOYMENT_TARGET

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
OUT_DIR="$SCRIPT_DIR/../build"
HEADERS="$REPO_ROOT/crates/stegoplus_core/include"
DEVICE=aarch64-apple-ios
SIM=aarch64-apple-ios-sim

if [[ "$(uname -s)" != "Darwin" ]] || ! command -v xcodebuild >/dev/null; then
  echo "error: this script requires macOS with Xcode (xcodebuild not found)" >&2
  exit 1
fi
for f in stegoplus.h module.modulemap; do
  [[ -f "$HEADERS/$f" ]] || { echo "error: missing $HEADERS/$f" >&2; exit 1; }
done

rustup target add "$DEVICE" "$SIM"

cd "$REPO_ROOT"
for t in "$DEVICE" "$SIM"; do
  echo "==> cargo build --release --target $t"
  cargo build -p stegoplus_core --release --target "$t"
done

# Report system libraries the static library expects the final link to
# provide. Add anything beyond libSystem to Xcode "Other Linker Flags".
echo "==> native static libs required at link time:"
cargo rustc -p stegoplus_core --release --target "$DEVICE" --crate-type staticlib \
  -- --print native-static-libs 2>&1 | grep -E "native-static-libs" || true

rm -rf "$OUT_DIR/StegoPlusCore.xcframework"
mkdir -p "$OUT_DIR"
xcodebuild -create-xcframework \
  -library "target/$DEVICE/release/libstegoplus_core.a" -headers "$HEADERS" \
  -library "target/$SIM/release/libstegoplus_core.a"    -headers "$HEADERS" \
  -output "$OUT_DIR/StegoPlusCore.xcframework"

echo "==> exported symbols (device slice):"
nm -gU "target/$DEVICE/release/libstegoplus_core.a" 2>/dev/null | grep " _stgplus_" | sort -u || true

echo "==> done: $OUT_DIR/StegoPlusCore.xcframework"
