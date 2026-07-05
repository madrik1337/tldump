#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${VENV_DIR:-$ROOT_DIR/.venv}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
INSTALL_SWIFT="${INSTALL_SWIFT:-auto}"

log() {
  printf '[tldump-deps] %s\n' "$*"
}

have() {
  command -v "$1" >/dev/null 2>&1
}

sudo_cmd() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

install_system_packages() {
  case "$(uname -s)" in
    Darwin)
      if have brew; then
        log "installing macOS packages with Homebrew"
        brew install python llvm || true
      else
        log "Homebrew not found; assuming Xcode Command Line Tools provide nm/swift-demangle"
      fi
      ;;
    Linux)
      if have apt-get; then
        log "installing Debian/Ubuntu packages"
        sudo_cmd apt-get update
        sudo_cmd apt-get install -y \
          ca-certificates \
          curl \
          gzip \
          llvm \
          python3 \
          python3-pip \
          python3-venv \
          tar \
          xz-utils
      elif have dnf; then
        log "installing Fedora/RHEL packages"
        sudo_cmd dnf install -y \
          ca-certificates \
          curl \
          gzip \
          llvm \
          python3 \
          python3-pip \
          python3-virtualenv \
          tar \
          xz
      elif have yum; then
        log "installing RHEL/CentOS packages"
        sudo_cmd yum install -y \
          ca-certificates \
          curl \
          gzip \
          llvm \
          python3 \
          python3-pip \
          tar \
          xz
      elif have pacman; then
        log "installing Arch packages"
        sudo_cmd pacman -Sy --needed \
          ca-certificates \
          curl \
          gzip \
          llvm \
          python \
          python-pip \
          tar \
          xz
      else
        log "unknown Linux package manager; install python3, pip, venv, curl, xz, tar, and llvm manually"
      fi
      ;;
    *)
      log "unsupported OS $(uname -s); continuing with Python package install only"
      ;;
  esac
}

ensure_python_venv() {
  log "creating/updating Python virtualenv at $VENV_DIR"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
  "$VENV_DIR/bin/python" -m pip install --upgrade pip setuptools wheel
  "$VENV_DIR/bin/python" -m pip install -r "$ROOT_DIR/requirements.txt"
}

find_swift_demangle() {
  if have swift-demangle; then
    command -v swift-demangle
    return 0
  fi
  local path
  for path in "$HOME"/.local/share/swiftly/toolchains/*/usr/bin/swift-demangle \
              "$HOME"/.swiftly/toolchains/*/usr/bin/swift-demangle; do
    if [ -x "$path" ]; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  return 1
}

ensure_swift_demangle() {
  if find_swift_demangle >/dev/null 2>&1; then
    log "swift-demangle found: $(find_swift_demangle)"
    return 0
  fi

  if [ "$(uname -s)" != "Linux" ]; then
    log "swift-demangle not found; install Xcode Command Line Tools or a Swift toolchain"
    return 1
  fi

  case "$INSTALL_SWIFT" in
    0|false|False|no|No)
      log "swift-demangle missing and INSTALL_SWIFT=$INSTALL_SWIFT"
      return 1
      ;;
  esac

  local arch swiftly_arch tmpdir
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) swiftly_arch="x86_64" ;;
    aarch64|arm64) swiftly_arch="aarch64" ;;
    *)
      log "Swiftly install does not know architecture $arch"
      return 1
      ;;
  esac

  tmpdir="$(mktemp -d)"
  log "installing Swiftly, then the latest Swift toolchain for swift-demangle"
  curl -fsSL "https://download.swift.org/swiftly/linux/swiftly-${swiftly_arch}.tar.gz" -o "$tmpdir/swiftly.tar.gz"
  tar -xzf "$tmpdir/swiftly.tar.gz" -C "$tmpdir"
  "$tmpdir/swiftly" init --quiet-shell-followup

  if find_swift_demangle >/dev/null 2>&1; then
    log "swift-demangle installed: $(find_swift_demangle)"
  else
    log "Swiftly finished, but swift-demangle was not found"
    return 1
  fi
}

write_env_file() {
  local env_file="$ROOT_DIR/.tldump-env"
  local nm_tool=""
  local swift_tool=""

  for name in llvm-nm llvm-nm-20 llvm-nm-19 llvm-nm-18 llvm-nm-17 llvm-nm-16 llvm-nm-15 llvm-nm-14 llvm-nm-13; do
    if have "$name"; then
      nm_tool="$(command -v "$name")"
      break
    fi
  done
  swift_tool="$(find_swift_demangle || true)"

  {
    printf 'export PATH=%q:$PATH\n' "$VENV_DIR/bin"
    if [ -n "$nm_tool" ]; then
      printf 'export TLDUMP_NM=%q\n' "$nm_tool"
    fi
    if [ -n "$swift_tool" ]; then
      printf 'export TLDUMP_SWIFT_DEMANGLE=%q\n' "$swift_tool"
    fi
  } > "$env_file"
  log "wrote $env_file"
}

verify_install() {
  log "verifying Python deps"
  "$VENV_DIR/bin/python" - <<'PY'
import capstone
import lief
print(f"capstone {capstone.__version__}")
print(f"lief {lief.__version__}")
PY
  log "verifying tools"
  "$VENV_DIR/bin/python" - <<'PY'
from tldump.demangle import _tool
from tldump.macho import NM
print(f"swift-demangle: {_tool()}")
print(f"nm fallback: {NM}")
PY
}

main() {
  install_system_packages
  ensure_python_venv
  ensure_swift_demangle
  write_env_file
  verify_install
  log "done"
  log "next shell can run: source .tldump-env"
}

main "$@"
