#!/usr/bin/env bash
# Install a released Bosun binary (Linux and macOS): download it, check it, and put it on your PATH. Nothing is built.
#
#   scripts/install.sh [--version vX.Y.Z] [--prefix DIR] [--yes]
#
# What it does, after asking you:
#   1. downloads SHA256SUMS and the archive for this machine from the GitHub release (the latest unless --version),
#   2. refuses to go on unless the archive's SHA-256 matches SHA256SUMS,
#   3. if `cosign` is installed, also checks the release signature (docs/releases-verify.md),
#   4. copies `bosun` to DIR/bin (default ~/.local/bin).
# It changes nothing else and needs no sudo. Download it and read it before you run it; do not pipe it into a shell.
#
# A checksum from the same place as the file guards against a damaged download, not against a hijacked release:
# the cosign check is the one that proves the file came from this repository's release workflow.
set -euo pipefail

repo="${BOSUN_REPO:-MacLeodTech/Bosun}"
base="${BOSUN_RELEASE_BASE:-https://github.com/$repo/releases}" # tests point this at a local server
version="latest"; prefix="${HOME}/.local"; yes=0

die() { echo "error: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "--version needs a value"; version="$2"; shift 2;;
    --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; prefix="$2"; shift 2;;
    -y|--yes) yes=1; shift;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) die "unknown option '$1' (try --help)";;
  esac
done

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu;;
  Linux-aarch64|Linux-arm64) target=aarch64-unknown-linux-gnu;;
  Darwin-x86_64) target=x86_64-apple-darwin;;
  Darwin-arm64) target=aarch64-apple-darwin;;
  *) die "no release binary for $(uname -s) $(uname -m). Build from source: scripts/setup.sh";;
esac

if command -v curl >/dev/null 2>&1; then fetch() { curl -fsSL --proto '=https,http' -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then fetch() { wget -q -O "$2" "$1"; }
else die "need curl or wget"; fi
if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "need sha256sum or shasum"; fi
command -v tar >/dev/null 2>&1 || die "need tar"

if [ "$version" = latest ]; then url="$base/latest/download"; else url="$base/download/$version"; fi
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

fetch "$url/SHA256SUMS" "$work/SHA256SUMS" || die "could not download $url/SHA256SUMS (is there a release yet?)"
line="$(grep -E " \*?bosun-[^ ]*-$target\.tar\.gz\$" "$work/SHA256SUMS" | head -n1 || true)"
[ -n "$line" ] || die "SHA256SUMS lists no archive for $target"
want="${line%% *}"; file="${line##* }"; file="${file#\*}"

echo "Bosun installer"
echo "  release:   $version ($file)"
echo "  from:      $url"
echo "  checks:    SHA-256 against SHA256SUMS$(command -v cosign >/dev/null 2>&1 && echo ', and the cosign signature' || echo ' (cosign is not installed, so the signature is not checked)')"
echo "  installs:  $prefix/bin/bosun   (no sudo, nothing else is changed)"
if [ "$yes" != 1 ]; then
  ( : </dev/tty ) 2>/dev/null || die "no terminal to ask on; run again with --yes"
  printf 'Go ahead? [y/N] ' >/dev/tty; read -r ans </dev/tty
  case "$ans" in y|Y|yes|YES) ;; *) echo "Nothing was done."; exit 1;; esac
fi

fetch "$url/$file" "$work/$file" || die "could not download $file"
got="$(sha "$work/$file")"
[ "$got" = "$want" ] || die "checksum mismatch for $file: expected $want, got $got. Nothing was installed."
echo "checksum ok: $got"

if command -v cosign >/dev/null 2>&1; then
  fetch "$url/SHA256SUMS.sigstore.json" "$work/SHA256SUMS.sigstore.json" || die "no signature bundle to check"
  cosign verify-blob \
    --certificate-identity-regexp "https://github.com/$repo/\\.github/workflows/release\\.yml@refs/tags/v.*" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --bundle "$work/SHA256SUMS.sigstore.json" "$work/SHA256SUMS" >/dev/null 2>&1 \
    || die "the signature on SHA256SUMS did not verify. Nothing was installed."
  echo "signature ok (signed by this repository's release workflow)"
fi

tar -xzf "$work/$file" -C "$work"
bin="$(find "$work" -type f -name bosun -perm -u+x | head -n1)"; [ -n "$bin" ] || die "the archive holds no bosun binary"
mkdir -p "$prefix/bin"; cp "$bin" "$prefix/bin/bosun.new"; chmod 755 "$prefix/bin/bosun.new"; mv "$prefix/bin/bosun.new" "$prefix/bin/bosun"
"$prefix/bin/bosun" --version
case ":$PATH:" in *":$prefix/bin:"*) ;; *) echo "note: $prefix/bin is not on your PATH. Add it, for example: export PATH=\"$prefix/bin:\$PATH\"";; esac
echo "Installed. Next: bosun doctor"
