#!/usr/bin/env bash
# Build libstegoplus_core.a (Rust staticlib) for iOS.
#
# Run on macOS with Xcode and rustup (locally or in Codemagic):
#   apps/stegoplus_ios/scripts/build-rust-ios.sh                # device + simulator
#   apps/stegoplus_ios/scripts/build-rust-ios.sh --device-only  # iPhone only (CI)
#
# Outputs (linked by apps/stegoplus_ios/project.yml):
#   target/aarch64-apple-ios/release/libstegoplus_core.a      physical iPhone (arm64)
#   target/aarch64-apple-ios-sim/release/libstegoplus_core.a  Simulator, Apple-silicon Mac
#
# IPHONEOS_DEPLOYMENT_TARGET must match the app's deployment target (16.0).
set -euo pipefail

DEVICE_ONLY=0
case "${1:-}" in
  "") ;;
  --device-only) DEVICE_ONLY=1 ;;
  *) echo "usage: $0 [--device-only]" >&2; exit 2 ;;
esac

: "${IPHONEOS_DEPLOYMENT_TARGET:=16.0}"
export IPHONEOS_DEPLOYMENT_TARGET

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
HEADERS="$REPO_ROOT/crates/stegoplus_core/include"

DEVICE=aarch64-apple-ios
SIM=aarch64-apple-ios-sim
TARGETS=("$DEVICE")
[[ $DEVICE_ONLY -eq 1 ]] || TARGETS+=("$SIM")

if [[ "$(uname -s)" != "Darwin" ]] || ! command -v xcrun >/dev/null; then
  echo "error: requires macOS with Xcode (xcrun not found)" >&2
  exit 1
fi
for f in stegoplus.h module.modulemap; do
  [[ -f "$HEADERS/$f" ]] || { echo "error: missing $HEADERS/$f" >&2; exit 1; }
done

echo "==> rustc $(rustc --version), deployment target $IPHONEOS_DEPLOYMENT_TARGET"
rustup target add "${TARGETS[@]}"

cd "$REPO_ROOT"
for t in "${TARGETS[@]}"; do
  echo "==> cargo build -p stegoplus_core --release --locked --target $t"
  cargo build -p stegoplus_core --release --locked --target "$t"
done

# System libraries the static library expects the final link to provide.
# project.yml links Security.framework; anything else listed here must be
# added to OTHER_LDFLAGS there.
echo "==> native static libs required at link time ($DEVICE):"
cargo rustc -p stegoplus_core --release --locked --target "$DEVICE" --crate-type staticlib \
  -- --print native-static-libs 2>&1 | grep -E "native-static-libs" || echo "(none reported)"

for t in "${TARGETS[@]}"; do
  lib="target/$t/release/libstegoplus_core.a"
  [[ -f "$lib" ]] || { echo "error: $lib was not produced" >&2; exit 1; }
  echo "==> $lib ($(du -h "$lib" | cut -f1))"
  syms="$(nm -gU "$lib" 2>/dev/null | grep -Eo '_stgplus_[a-z_]+' | sort -u || true)"
  echo "$syms"
  for s in _stgplus_encrypt_embed_png _stgplus_extract_decrypt_png _stgplus_free \
           _stgplus_generate_password _stgplus_generate_passphrase \
           _stgplus_vault_create _stgplus_vault_open _stgplus_vault_close _stgplus_vault_save \
           _stgplus_vault_reload _stgplus_vault_restore_backup _stgplus_vault_export_image _stgplus_vault_list \
           _stgplus_vault_get_secret _stgplus_vault_add _stgplus_vault_update _stgplus_vault_delete; do
    grep -qx "$s" <<<"$syms" || { echo "error: $s missing from $lib" >&2; exit 1; }
  done
done

echo "==> done"
