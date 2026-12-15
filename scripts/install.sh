#!/bin/sh
# Tether CLI one-click installer for Linux and macOS (Apple Silicon & Intel).
# Downloads the release archive and SHA256SUMS from GitHub Releases, verifies
# the SHA-256 checksum strictly, and installs `tether` to ~/.local/bin by default.
#
# Usage:
#   curl -fsSL https://tether.kfd.me/install.sh | sh
#   TETHER_VERSION=v0.1.0 curl -fsSL https://tether.kfd.me/install.sh | sh
#   TETHER_INSTALL_DIR=/usr/local/bin curl -fsSL https://tether.kfd.me/install.sh | sh

set -eu

REPO="${TETHER_REPO:-wrfly/tether}"
VERSION="${TETHER_VERSION:-latest}"
INSTALL_DIR="${TETHER_INSTALL_DIR:-$HOME/.local/bin}"

log() {
  printf '%s\n' "$*"
}

err() {
  printf 'tether install error: %s\n' "$*" >&2
}

die() {
  err "$*"
  exit 1
}

usage() {
  cat <<'EOF'
Tether CLI Installer (Linux & macOS)

Usage:
  install.sh [--version <tag>] [--dir <install-dir>]

Environment variables:
  TETHER_VERSION       Release tag to install (default: latest, e.g. v0.1.0)
  TETHER_INSTALL_DIR   Target directory for the tether binary (default: ~/.local/bin)
  TETHER_REPO          GitHub repository (default: wrfly/tether)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version)
      [ $# -ge 2 ] || die "missing value for $1"
      VERSION="$2"
      shift 2
      ;;
    -d|--dir)
      [ $# -ge 2 ] || die "missing value for $1"
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (use --help for usage)"
      ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp

detect_os() {
  raw_os="$(uname -s)"
  case "$raw_os" in
    Linux)
      printf 'linux'
      ;;
    Darwin)
      printf 'darwin'
      ;;
    MINGW*|MSYS*|CYGWIN*)
      die "native Windows builds are not yet available. Please install and run Tether inside WSL2 using this Linux installer."
      ;;
    *)
      die "unsupported operating system: $raw_os (supported: Linux, macOS)"
      ;;
  esac
}

detect_arch() {
  raw_arch="$(uname -m)"
  case "$raw_arch" in
    x86_64|amd64)
      printf 'amd64'
      ;;
    arm64|aarch64)
      printf 'arm64'
      ;;
    *)
      die "unsupported CPU architecture: $raw_arch (supported: amd64/x86_64, arm64/aarch64)"
      ;;
  esac
}

sha256_file() {
  target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target" | awk '{print $NF}'
  else
    die "no SHA-256 verification tool found (install sha256sum, shasum, or openssl)"
  fi
}

resolve_tag() {
  req="$1"
  if [ "$req" != "latest" ]; then
    case "$req" in
      v*) printf '%s' "$req" ;;
      *)  printf 'v%s' "$req" ;;
    esac
    return
  fi

  # Resolve via GitHub web redirect first to avoid unauthenticated API rate limits.
  effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  case "$effective_url" in
    *"/releases/tag/"*)
      tag="${effective_url##*/releases/tag/}"
      tag="${tag%%\?*}"
      tag="${tag%%#*}"
      if [ -n "$tag" ]; then
        printf '%s' "$tag"
        return
      fi
      ;;
  esac

  # Fallback to GitHub Releases API if redirect lookup was blocked or rewritten.
  api_tag="$(curl -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  [ -n "$api_tag" ] || die "failed to resolve latest release tag from https://github.com/${REPO}/releases"
  printf '%s' "$api_tag"
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
TAG="$(resolve_tag "$VERSION")"
VER="${TAG#v}"

case "$TAG" in
  v[0-9]*.[0-9]*.[0-9]*)
    ;;
  *)
    die "invalid release tag: $TAG"
    ;;
esac

ARCHIVE="tether_${VER}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
CHECKSUMS_URL="${BASE_URL}/SHA256SUMS"

TMPDIR_INSTALL="$(mktemp -d)"
cleanup() {
  rm -rf "$TMPDIR_INSTALL"
}
trap cleanup EXIT INT TERM

log "Installing tether ${TAG} (${OS}/${ARCH})..."
log "  Downloading ${ARCHIVE_URL}"
curl -fsSL --retry 3 --retry-delay 1 -o "${TMPDIR_INSTALL}/${ARCHIVE}" "$ARCHIVE_URL" \
  || die "failed to download ${ARCHIVE_URL}"

log "  Downloading ${CHECKSUMS_URL}"
curl -fsSL --retry 3 --retry-delay 1 -o "${TMPDIR_INSTALL}/SHA256SUMS" "$CHECKSUMS_URL" \
  || die "failed to download ${CHECKSUMS_URL}"

expected_sum="$(awk -v f="$ARCHIVE" '($2 == f || $2 == "*" f) { print $1; exit }' "${TMPDIR_INSTALL}/SHA256SUMS" | tr '[:upper:]' '[:lower:]')"
if [ -z "$expected_sum" ]; then
  die "checksum entry for ${ARCHIVE} not found in SHA256SUMS"
fi
case "$expected_sum" in
  *[!0-9a-f]*)
    die "malformed checksum in SHA256SUMS for ${ARCHIVE}"
    ;;
esac
if [ "${#expected_sum}" -ne 64 ]; then
  die "invalid SHA-256 checksum length in SHA256SUMS for ${ARCHIVE}"
fi

actual_sum="$(sha256_file "${TMPDIR_INSTALL}/${ARCHIVE}" | tr '[:upper:]' '[:lower:]')"
if [ "$actual_sum" != "$expected_sum" ]; then
  die "SHA-256 checksum mismatch for ${ARCHIVE} (expected ${expected_sum}, got ${actual_sum})"
fi
log "  SHA-256 verified: ${actual_sum}"

tar -xzf "${TMPDIR_INSTALL}/${ARCHIVE}" -C "${TMPDIR_INSTALL}"
[ -f "${TMPDIR_INSTALL}/tether" ] || die "archive ${ARCHIVE} did not contain expected 'tether' binary"

mkdir -p "$INSTALL_DIR"
tmp_bin="${INSTALL_DIR}/.tether.tmp.$$"
cp "${TMPDIR_INSTALL}/tether" "$tmp_bin"
chmod 755 "$tmp_bin"
mv -f "$tmp_bin" "${INSTALL_DIR}/tether"

log ""
log "Installed tether to ${INSTALL_DIR}/tether"
if "${INSTALL_DIR}/tether" version >/dev/null 2>&1; then
  log "  $("${INSTALL_DIR}/tether" version)"
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    log ""
    log "NOTE: ${INSTALL_DIR} is not currently in your PATH."
    log "Add it to your shell profile (~/.zshrc or ~/.bashrc):"
    log "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

log ""
log "Next steps:"
log "  1. tether login"
log "  2. tether up --dir ./your-project"
log "  3. Add https://tether.kfd.me/mcp in Gemini -> Settings -> Connected Apps"
