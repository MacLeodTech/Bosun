#!/usr/bin/env bash
# Check what building Bosun needs (Linux and macOS), say what is missing, and, only if you agree, install it and build.
#
#   scripts/setup.sh [--check] [--yes]
#     --check   only report; install and build nothing
#     --yes     do not ask (for scripts)
#
# Needs: git, a C compiler and linker, Rust (rustup; the version is pinned in rust-toolchain.toml and rustup fetches it
# on the first build), and Node 20 or newer with npm (the web UI). If you would rather not build, use
# scripts/install.sh to get a signed release binary instead. Packages are installed with your package manager
# (apt, dnf, pacman, zypper or Homebrew); sudo is used only for those, and only after you say yes.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

check=0; yes=0
for a in "$@"; do case "$a" in --check) check=1;; -y|--yes) yes=1;; -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; *) echo "unknown option '$a'" >&2; exit 2;; esac; done

have() { command -v "$1" >/dev/null 2>&1; }
ask() {
  [ "$yes" = 1 ] && return 0
  ( : </dev/tty ) 2>/dev/null || { echo "No terminal to ask on; run again with --yes." >&2; return 1; }
  printf '%s [y/N] ' "$1" >/dev/tty; read -r a </dev/tty; case "$a" in y|Y|yes|YES) return 0;; *) return 1;; esac
}

pm=""
if have apt-get; then pm=apt; elif have dnf; then pm=dnf; elif have pacman; then pm=pacman
elif have zypper; then pm=zypper; elif have brew; then pm=brew; fi

missing=(); pkgs=()
need() { missing+=("$1"); }
echo "Checking what building Bosun needs:"
row() { printf '  %-22s %s\n' "$1" "$2"; }

if have git; then row git "found ($(git --version | cut -d' ' -f3))"; else row git MISSING; need git; fi
if have cc || have gcc || have clang; then row "C compiler/linker" found; else row "C compiler/linker" MISSING; need cc; fi
if have rustup && have cargo; then row Rust "found ($(rustc --version 2>/dev/null | cut -d' ' -f2))"
elif have cargo; then row Rust "found, but not through rustup (the pinned toolchain needs rustup)"; need rustup
else row Rust MISSING; need rustup; fi
node_ok=0
if have node && have npm; then
  nv="$(node --version | sed 's/^v//; s/\..*//')"
  if [ "${nv:-0}" -ge 20 ] 2>/dev/null; then node_ok=1; row Node "found (v$(node --version | sed 's/^v//'))"; else row Node "too old (v$nv; need 20 or newer)"; need node; fi
else row "Node and npm" MISSING; need node; fi

if [ "${#missing[@]}" -eq 0 ]; then
  echo "Everything is there."
  [ "$check" = 1 ] && exit 0
else
  echo
  echo "Missing: ${missing[*]}"
  [ "$check" = 1 ] && { echo "(--check: nothing installed.)"; exit 1; }
  for m in "${missing[@]}"; do
    case "$m:$pm" in
      git:apt|git:dnf|git:pacman|git:zypper|git:brew) pkgs+=(git);;
      cc:apt) pkgs+=(build-essential pkg-config);; cc:dnf) pkgs+=(gcc gcc-c++ make pkgconf-pkg-config);;
      cc:pacman) pkgs+=(base-devel);; cc:zypper) pkgs+=(gcc gcc-c++ make pkg-config);;
      cc:brew) echo "A C compiler comes with the Xcode command line tools: run  xcode-select --install"; exit 1;;
      node:apt) pkgs+=(nodejs npm);; node:dnf|node:zypper) pkgs+=(nodejs npm);; node:pacman) pkgs+=(nodejs npm);; node:brew) pkgs+=(node);;
    esac
  done
  if [ "${#pkgs[@]}" -gt 0 ]; then
    case "$pm" in
      apt) cmd=(sudo apt-get install -y "${pkgs[@]}");; dnf) cmd=(sudo dnf install -y "${pkgs[@]}");;
      pacman) cmd=(sudo pacman -S --needed "${pkgs[@]}");; zypper) cmd=(sudo zypper install -y "${pkgs[@]}");;
      brew) cmd=(brew install "${pkgs[@]}");;
      *) echo "No supported package manager found. Install by hand: ${pkgs[*]}"; exit 1;;
    esac
    echo
    echo "I would run:  ${cmd[*]}"
    ask "Install these packages?" || { echo "Nothing installed."; exit 1; }
    "${cmd[@]}" || { echo "The package install failed." >&2; exit 1; }
    if printf '%s\n' "${missing[@]}" | grep -qx node && have node; then
      nv="$(node --version | sed 's/^v//; s/\..*//')"
      [ "${nv:-0}" -ge 20 ] 2>/dev/null || { echo "Your package manager's Node is v$nv; Bosun needs 20 or newer. Install a newer one (https://nodejs.org or nvm) and run this again." >&2; exit 1; }
    fi
  fi
  if printf '%s\n' "${missing[@]}" | grep -qx rustup; then
    echo
    echo "I would download the rustup installer from https://sh.rustup.rs and run it (it installs into ~/.cargo and"
    echo "~/.rustup, needs no sudo, and adds ~/.cargo/bin to your shell profile)."
    ask "Install Rust with rustup?" || { echo "Nothing more installed."; exit 1; }
    have curl || { echo "need curl" >&2; exit 1; }
    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal || exit 1
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
fi

echo
if ask "Build Bosun now (web UI, then the engine in release mode)? This takes several minutes."; then
  exec scripts/bosun.sh build engine
fi
echo "Done. Later: scripts/bosun.sh build"
