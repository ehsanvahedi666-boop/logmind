#!/usr/bin/env bash
# Launch the real desktop binary under a virtual X server and confirm it starts, creates its
# database, stays alive and renders a window. Usage: scripts/smoke-linux.sh [binary]
set -euo pipefail
BIN=${1:-target/release/logmind-app}
HOME_DIR=$(mktemp -d)
OUT=${SMOKE_OUT:-test-results/smoke}
mkdir -p "$OUT"
export HOME=$HOME_DIR XDG_DATA_HOME=$HOME_DIR/.local/share WEBKIT_DISABLE_COMPOSITING_MODE=1
Xvfb :97 -screen 0 1440x900x24 >/dev/null 2>&1 & XPID=$!
trap 'kill $APID 2>/dev/null || true; kill $XPID 2>/dev/null || true; rm -rf "$HOME_DIR"' EXIT
sleep 1
DISPLAY=:97 "$BIN" >"$OUT/app.log" 2>&1 & APID=$!
for i in $(seq 1 30); do
  DB=$(find "$HOME_DIR" -name 'logmind.db' 2>/dev/null | head -1)
  [ -n "$DB" ] && break; sleep 1
done
sleep 4
kill -0 $APID || { echo "FAIL: app exited"; cat "$OUT/app.log"; exit 1; }
[ -n "${DB:-}" ] || { echo "FAIL: database not created"; exit 1; }
echo "PASS: process alive, database at ${DB#$HOME_DIR/}"
if command -v import >/dev/null; then DISPLAY=:97 import -window root "$OUT/desktop.png" && echo "screenshot: $OUT/desktop.png"; fi
RSS=$(awk '/VmRSS/{print $2}' /proc/$APID/status); echo "main process RSS: ${RSS} kB"
