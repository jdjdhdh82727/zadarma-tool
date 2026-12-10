#!/usr/bin/env sh
set -eu

REPO="jdjdhdh82727/zadarma-tool"
VERSION="v1.0.0"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    TARGET="x86_64-unknown-linux-musl"
    ;;
  aarch64|arm64)
    TARGET="aarch64-unknown-linux-musl"
    ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

TARBALL="zadarma-tool-${VERSION}-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${TARBALL}..."
curl -fsSL "${BASE_URL}/${TARBALL}" -o "${TMP_DIR}/${TARBALL}"

echo "Downloading SHA256SUMS.txt..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep " ${TARBALL}\$" SHA256SUMS.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep " ${TARBALL}\$" SHA256SUMS.txt | shasum -a 256 -c -)
else
  echo "Warning: sha256sum/shasum not found; skipping checksum verification." >&2
fi

tar -xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR"

install_binary() {
  dest_dir="$1"
  if [ -w "$dest_dir" ] || { [ ! -e "$dest_dir" ] && mkdir -p "$dest_dir" 2>/dev/null; }; then
    mkdir -p "$dest_dir"
    install -m 0755 "${TMP_DIR}/zadarma-tool" "${dest_dir}/zadarma-tool"
    INSTALLED_PATH="${dest_dir}/zadarma-tool"
    return 0
  fi

  if command -v sudo >/dev/null 2>&1; then
    echo "Permission denied for ${dest_dir}; retrying with sudo..."
    sudo mkdir -p "$dest_dir"
    sudo install -m 0755 "${TMP_DIR}/zadarma-tool" "${dest_dir}/zadarma-tool"
    INSTALLED_PATH="${dest_dir}/zadarma-tool"
    return 0
  fi

  return 1
}

if install_binary "$INSTALL_DIR"; then
  echo "Installed zadarma-tool ${VERSION} (${TARGET}) successfully to ${INSTALLED_PATH}"
else
  FALLBACK_DIR="${HOME}/.local/bin"
  echo "Warning: cannot write to ${INSTALL_DIR} and sudo is unavailable; falling back to ${FALLBACK_DIR}." >&2
  mkdir -p "$FALLBACK_DIR"
  install -m 0755 "${TMP_DIR}/zadarma-tool" "${FALLBACK_DIR}/zadarma-tool"
  echo "Installed zadarma-tool ${VERSION} (${TARGET}) successfully to ${FALLBACK_DIR}/zadarma-tool"
fi
