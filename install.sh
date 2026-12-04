#!/bin/sh
# Linux Clinic installer — take your penguin to the vet.
# Installs the `clinic` binary to ~/.local/bin. No sudo, no telemetry.
# Usage: curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
set -eu

REPO="sudoRmMyLife/linux-clinic"
INSTALL_DIR="${CLINIC_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'clinic install: %s\n' "$*" >&2; exit 1; }

# --- detect architecture ----------------------------------------------------
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
  *) die "unsupported architecture: $arch (x86_64 and aarch64 are supported)" ;;
esac

# --- pick a downloader --------------------------------------------------------
if command -v curl >/dev/null 2>&1; then
  download() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  download() { wget -q "$1" -O "$2"; }
else
  die "need curl or wget to download"
fi

# --- resolve version ----------------------------------------------------------
version="${CLINIC_VERSION:-}"
if [ -z "$version" ]; then
  # Follow the redirect from /releases/latest to learn the tag.
  if command -v curl >/dev/null 2>&1; then
    version="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed 's|.*/tag/||')"
  else
    version="$(wget -qO- --server-response "https://github.com/$REPO/releases/latest" 2>&1 | grep -i '^  Location:' | tail -1 | sed 's|.*/tag/||;s|[[:space:]]||g')"
  fi
fi
[ -n "$version" ] || die "could not determine the latest release version"

tarball="clinic-$version-$target.tar.gz"
base="https://github.com/$REPO/releases/download/$version"

# --- download -----------------------------------------------------------------
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading Linux Clinic $version ($target)..."
download "$base/$tarball" "$tmp/$tarball" || die "download failed: $base/$tarball"

# --- verify checksum when available --------------------------------------------
if download "$base/$tarball.sha256" "$tmp/$tarball.sha256" 2>/dev/null; then
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$tmp" && sha256sum -c "$tarball.sha256" >/dev/null) || die "checksum verification failed"
    say "Checksum verified."
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$tmp" && shasum -a 256 -c "$tarball.sha256" >/dev/null) || die "checksum verification failed"
    say "Checksum verified."
  else
    say "No sha256 tool found; skipping checksum verification."
  fi
else
  say "No checksum file published for this release; skipping verification."
fi

# --- install --------------------------------------------------------------------
tar -xzf "$tmp/$tarball" -C "$tmp"
mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmp/clinic" "$INSTALL_DIR/clinic" 2>/dev/null || {
  cp "$tmp/clinic" "$INSTALL_DIR/clinic"
  chmod 0755 "$INSTALL_DIR/clinic"
}

say ""
say "Linux Clinic $version installed to $INSTALL_DIR/clinic"

case ":$PATH:" in
  *":$INSTALL_DIR:"*)
    say "Run your first checkup:  clinic"
    ;;
  *)
    say "Add it to your PATH, then run your first checkup:"
    say "  export PATH=\"$INSTALL_DIR:\$PATH\""
    say "  clinic"
    say "(Add the export line to your ~/.bashrc or ~/.zshrc to keep it.)"
    ;;
esac
