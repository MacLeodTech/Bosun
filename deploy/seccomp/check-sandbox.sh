#!/bin/sh
# Run inside a container that has Playwright's headless Chromium: starts it with its own sandbox on and checks that it renders a page.
set -eu
b=$(ls -d /ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell | head -1)
echo "uid=$(id -u) binary=$b"
# Sandbox ON (no --no-sandbox): the run fails if the profile blocks what Chromium's namespace sandbox needs.
out=$(timeout 60 "$b" --headless --disable-gpu --user-data-dir=/tmp/p --dump-dom 'data:text/html,<p id=x>ok</p>' 2>/tmp/err) || { cat /tmp/err; exit 1; }
echo "$out" | grep -q 'id="x"'
echo "sandboxed browser ran"
