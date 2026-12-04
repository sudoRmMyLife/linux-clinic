#!/bin/sh
# Linux Clinic installer: take your penguin to the vet.
# Installs the `clinic` binary to ~/.local/bin. No sudo, no telemetry.
# Usage: curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
#
# Downloads use plain github.com release URLs only. The GitHub API is
# never called: its rate limits can refuse installs from shared IP
# addresses, and an installer must not fail for that.
set -eu

REPO="sudoRmMyLife/linux-clinic"

say() { printf '%s\n' "$*"; }
die() { printf 'clinic install: %s\n' "$*" >&2; exit 1; }

[ -n "${HOME:-}" ] || die "HOME is not set; set HOME or CLINIC_INSTALL_DIR and retry"
INSTALL_DIR="${CLINIC_INSTALL_DIR:-$HOME/.local/bin}"

# --- detect architecture ----------------------------------------------------
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
  *) die "unsupported architecture: $arch (x86_64 and aarch64 are supported)" ;;
esac

# --- pick a downloader --------------------------------------------------------
if command -v curl >/dev/null 2>&1; then
  # No -S: a missing alias asset is an expected 404 on the probe
  # route, and curl's own error line would read like a failure.
  # Real failures are reported by the die messages below.
  download() { curl -fsL --proto '=https' --tlsv1.2 "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  download() { wget -q "$1" -O "$2"; }
else
  die "need curl or wget to download"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- fetch and verify one release asset --------------------------------------
# $1 = base URL, $2 = tarball name. Returns nonzero when the asset or
# its checksum cannot be fetched, so the caller can try another route.
# A checksum mismatch is fatal: a corrupted or tampered download must
# never fall through to an install.
fetch_and_verify() {
  download "$1/$2" "$tmp/$2" || return 1
  download "$1/$2.sha256" "$tmp/$2.sha256" || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$tmp" && sha256sum -c "$2.sha256" >/dev/null) || die "checksum verification failed"
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$tmp" && shasum -a 256 -c "$2.sha256" >/dev/null) || die "checksum verification failed"
  else
    die "need sha256sum or shasum to verify the download"
  fi
  say "Checksum verified."
}

# --- resolve which asset to download ------------------------------------------
version="${CLINIC_VERSION:-}"
tarball=""

if [ -n "$version" ]; then
  case "$version" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) die "unexpected release version: $version" ;;
  esac
  tarball="clinic-$version-$target.tar.gz"
  say "Downloading Linux Clinic $version ($target)..."
  fetch_and_verify "https://github.com/$REPO/releases/download/$version" "$tarball" \
    || die "download failed: https://github.com/$REPO/releases/download/$version/$tarball"
else
  # Preferred route: the version-less asset on the latest release.
  # One fixed URL, no version lookup of any kind.
  alias_tarball="clinic-$target.tar.gz"
  say "Downloading Linux Clinic ($target)..."
  if fetch_and_verify "https://github.com/$REPO/releases/latest/download" "$alias_tarball"; then
    tarball="$alias_tarball"
  else
    # Older releases have no version-less asset. Learn the tag from
    # the /releases/latest redirect (a plain github.com page, not
    # the API) and fetch the versioned asset instead.
    say "Latest-release shortcut unavailable; resolving the version directly..."
    if command -v curl >/dev/null 2>&1; then
      version="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed 's|.*/tag/||')"
    else
      version="$(wget -qO- --server-response "https://github.com/$REPO/releases/latest" 2>&1 | grep -i '^  Location:' | tail -1 | sed 's|.*/tag/||;s|[[:space:]]||g')"
    fi
    [ -n "$version" ] || die "could not determine the latest release version"
    case "$version" in
      v[0-9]*.[0-9]*.[0-9]*) ;;
      *) die "unexpected release version: $version" ;;
    esac
    tarball="clinic-$version-$target.tar.gz"
    say "Downloading Linux Clinic $version ($target)..."
    fetch_and_verify "https://github.com/$REPO/releases/download/$version" "$tarball" \
      || die "download failed: https://github.com/$REPO/releases/download/$version/$tarball"
  fi
fi

# --- install --------------------------------------------------------------------
tar -xzf "$tmp/$tarball" -C "$tmp"
[ -f "$tmp/clinic" ] || die "release tarball did not contain the clinic binary"
mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmp/clinic" "$INSTALL_DIR/clinic" 2>/dev/null || {
  cp "$tmp/clinic" "$INSTALL_DIR/clinic"
  chmod 0755 "$INSTALL_DIR/clinic"
}

# Name the installed version when it can be known: the pinned or
# resolved tag, or the binary's own --version on the shortcut route.
if [ -z "$version" ]; then
  version="$("$INSTALL_DIR/clinic" --version 2>/dev/null | sed 's/^clinic[[:space:]]*//;s/^/v/')" || version=""
  case "$version" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) version="" ;;
  esac
fi

say ""
if [ -n "$version" ]; then
  say "Linux Clinic $version installed to $INSTALL_DIR/clinic"
else
  say "Linux Clinic installed to $INSTALL_DIR/clinic"
fi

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
