#!/usr/bin/env bash
# Run before pushing: the cheap checks CI would fail on, chosen by what changed against origin/main.
#
#   scripts/preflight.sh          the quick checks that apply to the diff (about a minute once built)
#   scripts/preflight.sh --full   also `cargo test` and, when web/ or e2e/ changed, the Playwright suite
#
# Memory: builds use CARGO_BUILD_JOBS (default 2) so a laptop or small server is not starved.
# Optional tools (cargo-deny, cargo-machete, actionlint, zizmor) are skipped with a note when not installed.
set -uo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RUSTFLAGS="${RUSTFLAGS:--D warnings}"

full=0
[ "${1:-}" = "--full" ] && full=1

base=$(git merge-base HEAD origin/main 2>/dev/null || echo HEAD~1)
changed=$( { git diff --name-only "$base"; git ls-files --others --exclude-standard; } | sort -u)
touched() { grep -qE "$1" <<<"$changed"; }

failed=()
run() {
  local name=$1; shift
  printf '\n== %s\n' "$name"
  if "$@"; then echo "ok: $name"; else failed+=("$name"); echo "FAILED: $name"; fi
}
have() { command -v "$1" >/dev/null 2>&1; }
skip() { printf '\n== %s\nskipped: %s\n' "$1" "$2"; }

if touched '\.rs$|Cargo\.(toml|lock)$|rust-toolchain'; then
  run "fmt" cargo fmt --all --check
  run "clippy" cargo clippy --all-targets --locked -- -D warnings
  run "docs (warnings are errors)" env RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --locked
fi

if touched 'Cargo\.(toml|lock)$|deny\.toml'; then
  if have cargo-deny; then run "cargo deny (yanked crates, licences, bans)" cargo deny --workspace check
  else skip "cargo deny" "cargo install cargo-deny --locked"; fi
  if have cargo-machete; then run "unused dependencies" cargo machete
  else skip "cargo machete" "cargo install cargo-machete --locked"; fi
fi

if touched '^web/'; then
  run "web check" bash -c 'cd web && npm run check'
  run "web unit tests" bash -c 'cd web && npm test'
fi

if touched '^\.github/'; then
  if have actionlint; then run "actionlint" actionlint; else skip "actionlint" "not installed"; fi
  if have zizmor; then run "zizmor" zizmor .; else skip "zizmor" "not installed"; fi
fi

if touched '^docs/|roadmap\.md|^scripts/build-docs\.py'; then
  run "docs site (broken links)" python3 scripts/build-docs.py "${TMPDIR:-/tmp}/bosun-docs-site"
fi

if [ "$full" = 1 ]; then
  run "cargo test" cargo test --locked --no-fail-fast
  if touched '^(web|e2e)/'; then
    run "build web and binaries for e2e" bash -c '(cd web && npm run build) && cargo build -p bosun -p bosun-lookout -p bosun-testbed'
    run "e2e (Playwright)" bash -c 'cd e2e && npm ci && npx playwright install chromium && npx playwright test --workers=1'
  fi
fi

if [ "${#failed[@]}" -gt 0 ]; then
  printf '\nNot ready to push. Failed: %s\n' "${failed[*]}"
  exit 1
fi
printf '\nPreflight passed.\n'
