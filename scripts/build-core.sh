#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
SIDECAR_DIR="$ROOT_DIR/src-tauri/sidecar"
TARGET="${1:-desktop}"

mkdir -p "$SIDECAR_DIR"

CHECKSUM_FILE="$SIDECAR_DIR/checksums.sha256"

update_checksum() {
  local file_path="$1"
  local file_name hash tmp_file
  file_name="$(basename "$file_path")"
  if command -v sha256sum >/dev/null 2>&1; then
    hash="$(sha256sum "$file_path" | awk '{print $1}')"
  else
    hash="$(shasum -a 256 "$file_path" | awk '{print $1}')"
  fi
  hash="$(echo "$hash" | tr '[:upper:]' '[:lower:]')"
  tmp_file="${CHECKSUM_FILE}.tmp"
  if [[ -f "$CHECKSUM_FILE" ]]; then
    grep -vE "[[:space:]]+${file_name}$" "$CHECKSUM_FILE" > "$tmp_file" || true
  else
    : > "$tmp_file"
  fi
  printf '%s  %s\n' "$hash" "$file_name" >> "$tmp_file"
  LC_ALL=C sort -u "$tmp_file" > "$CHECKSUM_FILE"
  rm -f "$tmp_file"
  echo "[build-core] Recorded SHA-256 ($file_name): $hash"
}

build_desktop() {
  local os arch out target_triple
  if [[ "${TARGET}" == "macos-arm64" ]]; then
    GOOS="darwin"
    GOARCH="arm64"
    target_triple="aarch64-apple-darwin"
  else
    os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"
    case "$arch" in
      x86_64|amd64) GOARCH="amd64" ;;
      arm64|aarch64) GOARCH="arm64" ;;
      *) echo "Unsupported arch: $arch" >&2; exit 1 ;;
    esac

    case "$os" in
      darwin)
        GOOS="darwin"
        target_triple="${WEIGE_TARGET_TRIPLE:-$(rustc -Vv | sed -n 's/host: //p' || echo "${arch}-apple-darwin")}"
        ;;
      linux)
        GOOS="linux"
        target_triple="${WEIGE_TARGET_TRIPLE:-$(rustc -Vv | sed -n 's/host: //p' || echo "${arch}-unknown-linux-gnu")}"
        ;;
      *)
        echo "Use build-core.ps1 on Windows." >&2
        exit 1
        ;;
    esac
  fi

  out="$SIDECAR_DIR/weige-core-$target_triple"
  echo "[build-core] Building $GOOS/$GOARCH -> $out"
  (
    cd "$CORE_DIR"
    GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
      go build -trimpath -tags "with_gvisor" -ldflags "-s -w" -o "$out" ./cmd/weige-core
    chmod +x "$out"
    cp "$out" "$SIDECAR_DIR/weige-core"
    chmod +x "$SIDECAR_DIR/weige-core"
  )
  update_checksum "$out"
  update_checksum "$SIDECAR_DIR/weige-core"
}

build_android() {
  if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    echo "ANDROID_NDK_HOME is not set" >&2
    exit 1
  fi
  local host_tag="linux-x86_64"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    if [[ -d "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-arm64" && "$(uname -m)" == "arm64" ]]; then
      host_tag="darwin-arm64"
    else
      host_tag="darwin-x86_64"
    fi
  fi
  local toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host_tag/bin"
  local jni_root="$ROOT_DIR/src-tauri/gen/android/app/src/main/jniLibs"

  build_abi() {
    local abi="$1" goarch="$2" cc="$3"
    local out_dir="$jni_root/$abi"
    mkdir -p "$out_dir"
    (
      cd "$CORE_DIR"
      GOOS=android GOARCH="$goarch" CGO_ENABLED=1 CC="$cc" \
        CGO_LDFLAGS="-llog -landroid -Wl,-soname,libweige_core.so" \
        go build -trimpath -buildmode=c-shared -tags "with_gvisor" -ldflags "-s -w" -o "$out_dir/libweige_core.so" ./mobile
      rm -f "$out_dir/libweige_core.h"
    )
  }

  build_abi "arm64-v8a" "arm64" "$toolchain/aarch64-linux-android24-clang"
  build_abi "x86_64" "amd64" "$toolchain/x86_64-linux-android24-clang"
}

case "$TARGET" in
  desktop|macos-arm64) build_desktop ;;
  android) build_android ;;
  all) build_desktop; build_android ;;
  *) echo "Usage: $0 [desktop|macos-arm64|android|all]" >&2; exit 1 ;;
esac
