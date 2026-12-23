#!/bin/sh
# Install or upgrade sima on Linux or macOS:
#   curl -fsSL https://raw.githubusercontent.com/leuteris99/sima/main/install.sh | sh
#
# Options (environment variables):
#   SIMA_VERSION=v0.1.0             Install a specific release (default: latest)
#   SIMA_INSTALL_DIR=/usr/local/bin Install location (default: where sima already is, otherwise
#                                   ~/.local/bin, or /usr/local/bin as root)
#   SIMA_INSTALL_CLOUDFLARED=yes|no Answer the cloudflared question up front
#   SIMA_REPO=owner/repo            GitHub repository to download from

set -eu

REPO="${SIMA_REPO:-leuteris99/sima}"
CLOUDFLARED_URL="https://github.com/cloudflare/cloudflared/releases/latest/download"

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

download() {
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1"
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | awk '{print $1}'
    elif have shasum; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "sha256sum or shasum is required to verify the download"
    fi
}

# Copy next to the destination, then rename, so a running binary can be replaced safely.
install_binary() {
    cp "$1" "$INSTALL_DIR/.$2.new.$$" &&
        chmod 755 "$INSTALL_DIR/.$2.new.$$" &&
        mv -f "$INSTALL_DIR/.$2.new.$$" "$INSTALL_DIR/$2"
}

detect_platform() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$arch" in
        x86_64 | amd64) arch=x86_64 cf_arch=amd64 ;;
        aarch64 | arm64) arch=aarch64 cf_arch=arm64 ;;
        *) die "unsupported CPU architecture: $arch" ;;
    esac
    case "$os" in
        Linux)
            TARGET="$arch-unknown-linux-musl"
            CLOUDFLARED_ASSET="cloudflared-linux-$cf_arch"
            ;;
        Darwin)
            TARGET="$arch-apple-darwin"
            CLOUDFLARED_ASSET="cloudflared-darwin-$cf_arch.tgz"
            ;;
        *) die "unsupported operating system: $os (sima releases cover Linux and macOS)" ;;
    esac
}

# Follow the /releases/latest redirect to .../releases/tag/vX.Y.Z (no API rate limits).
latest_version() {
    url=$(curl --proto '=https' --tlsv1.2 -fsS --retry 3 -o /dev/null -w '%{redirect_url}' \
        "https://github.com/$REPO/releases/latest") || return 1
    case "$url" in
        */releases/tag/v*) printf '%s\n' "${url##*/tag/v}" ;;
        *) return 1 ;;
    esac
}

# True if version $1 is newer than $2, comparing major.minor.patch only.
is_newer() {
    awk -v a="${1%%[-+]*}" -v b="${2%%[-+]*}" 'BEGIN {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 > y[i] + 0)
        exit 1
    }'
}

# Upgrade an existing sima where it is; otherwise use the default location.
choose_install_dir() {
    if [ "$(id -u)" -eq 0 ]; then
        INSTALL_DIR=/usr/local/bin
    else
        INSTALL_DIR="$HOME/.local/bin"
    fi
    if [ -n "${SIMA_INSTALL_DIR:-}" ]; then
        INSTALL_DIR="$SIMA_INSTALL_DIR"
    else
        existing=$(command -v sima || true)
        case "$existing" in
            /*) INSTALL_DIR=$(dirname "$existing") ;;
        esac
    fi
}

install_sima() {
    installed=""
    if [ -x "$INSTALL_DIR/sima" ]; then
        installed=$("$INSTALL_DIR/sima" --version 2>/dev/null | awk '{print $2}') || installed=""
    fi

    if [ -n "${SIMA_VERSION:-}" ]; then
        version="${SIMA_VERSION#v}"
    else
        version=$(latest_version) || die "could not find a published release of $REPO"
        if [ "$installed" = "$version" ]; then
            say "sima $installed is already up to date ($INSTALL_DIR/sima)."
            return
        elif [ -n "$installed" ] && is_newer "$installed" "$version"; then
            say "sima $installed is newer than the latest release ($version); keeping it ($INSTALL_DIR/sima)."
            return
        fi
    fi

    asset="sima-$TARGET.tar.gz"
    base="https://github.com/$REPO/releases/download/v$version"
    say "Downloading sima $version ($TARGET)..."
    download "$base/$asset" "$TMP/$asset" || die "could not download $base/$asset"
    download "$base/SHA256SUMS" "$TMP/SHA256SUMS" || die "could not download $base/SHA256SUMS"

    expected=$(awk -v name="$asset" '$2 == name {print $1}' "$TMP/SHA256SUMS")
    [ -n "$expected" ] || die "$asset is not listed in SHA256SUMS"
    actual=$(sha256_of "$TMP/$asset")
    [ "$expected" = "$actual" ] || die "checksum mismatch for $asset; nothing was changed"

    tar -xzf "$TMP/$asset" -C "$TMP" sima
    "$TMP/sima" --version >/dev/null || die "the downloaded sima does not run on this machine; nothing was changed"
    install_binary "$TMP/sima" sima || die "could not write to $INSTALL_DIR"
    if [ -n "$installed" ] && [ "$installed" != "$version" ]; then
        say "Changed sima from $installed to $version ($INSTALL_DIR/sima)"
    else
        say "Installed sima $version to $INSTALL_DIR/sima"
    fi
}

# Under `curl | sh` stdin is the script itself, so questions go through the terminal.
confirm_cloudflared() {
    case "${SIMA_INSTALL_CLOUDFLARED:-}" in
        [Yy]*) return 0 ;;
        [Nn]*) return 1 ;;
    esac
    if ! (: </dev/tty) 2>/dev/null; then
        warn "no terminal available to ask about cloudflared"
        return 1
    fi
    printf 'sima needs cloudflared, which is not installed. Install it now to %s? [Y/n] ' "$INSTALL_DIR" >/dev/tty
    read -r answer </dev/tty || return 1
    case "$answer" in
        '' | [Yy]*) return 0 ;;
        *) return 1 ;;
    esac
}

install_cloudflared() {
    say "Downloading cloudflared from Cloudflare's GitHub releases..."
    download "$CLOUDFLARED_URL/$CLOUDFLARED_ASSET" "$TMP/$CLOUDFLARED_ASSET" || return 1
    case "$CLOUDFLARED_ASSET" in
        *.tgz) tar -xzf "$TMP/$CLOUDFLARED_ASSET" -C "$TMP" cloudflared || return 1 ;;
        *) mv "$TMP/$CLOUDFLARED_ASSET" "$TMP/cloudflared" || return 1 ;;
    esac
    chmod 755 "$TMP/cloudflared" || return 1
    version=$("$TMP/cloudflared" --version) || return 1
    install_binary "$TMP/cloudflared" cloudflared || return 1
    say "Installed $version to $INSTALL_DIR/cloudflared"
}

ensure_cloudflared() {
    if have cloudflared || [ -x "$INSTALL_DIR/cloudflared" ]; then
        say "cloudflared is already installed."
    elif confirm_cloudflared; then
        install_cloudflared || warn "cloudflared could not be installed; sima is installed, but cannot connect without it"
    else
        warn "skipped cloudflared; sima cannot connect without it"
        say "Install it later: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
    fi
}

check_path() {
    case ":$PATH:" in
        *":$INSTALL_DIR:"*) ;;
        *)
            say ""
            say "$INSTALL_DIR is not on your PATH. Add this line to your shell profile (e.g. ~/.bashrc or ~/.zshrc):"
            say "  export PATH=\"$INSTALL_DIR:\$PATH\""
            return
            ;;
    esac
    found=$(command -v sima || true)
    if [ -n "$found" ] && [ "$found" != "$INSTALL_DIR/sima" ]; then
        warn "another sima at $found comes first on your PATH"
    fi
}

main() {
    have curl || die "curl is required"
    have tar || die "tar is required"
    detect_platform

    choose_install_dir
    mkdir -p "$INSTALL_DIR" || die "could not create $INSTALL_DIR"
    [ -w "$INSTALL_DIR" ] || die "$INSTALL_DIR is not writable; set SIMA_INSTALL_DIR or run as root"

    TMP=$(mktemp -d)
    trap 'rm -rf "$TMP"' EXIT
    trap 'exit 1' HUP INT TERM

    install_sima
    ensure_cloudflared
    check_path

    if [ -z "$installed" ]; then
        say ""
        say "Next: run 'sima init' to connect your Cloudflare account, then 'sima doctor' to check the setup."
    fi
}

# Called last so a partially downloaded script does nothing.
main "$@"
