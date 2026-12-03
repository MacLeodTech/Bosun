#!/usr/bin/env bash
# Fill the winget manifest templates in packaging/winget for one release and write them to a directory, ready for a
# pull request to microsoft/winget-pkgs (manifests/m/MacLeodTech/Bosun/<version>/).
#
#   scripts/winget-manifest.sh 0.3.0 path/to/bosun-desktop-v0.3.0-x86_64-pc-windows-msvc-setup.exe out-dir
#
# The installer must already be on the GitHub release (its URL is derived from the file name); the SHA-256 is
# computed from the local copy. With `winget` installed, run `winget validate out-dir` afterwards.
set -euo pipefail
[ $# -eq 3 ] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
ver=${1#v}; file=$2; out=$3
case "$ver" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "version must look like 1.2.3" >&2; exit 2;; esac
[ -f "$file" ] || { echo "no such file: $file" >&2; exit 2; }
sha=$(sha256sum "$file" | cut -d' ' -f1 | tr a-f A-F)
url="https://github.com/MacLeodTech/Bosun/releases/download/v$ver/$(basename "$file")"
here=$(cd "$(dirname "$0")/../packaging/winget" && pwd)
mkdir -p "$out"
for t in "$here"/*.yaml; do
  sed -e "s|@VERSION@|$ver|g" -e "s|@URL@|$url|g" -e "s|@SHA256@|$sha|g" "$t" > "$out/$(basename "$t" | sed 's/^Bosun\.Bosun/MacLeodTech.Bosun/')"
done
echo "wrote $(ls "$out" | wc -l) manifests to $out (installer $url)"
