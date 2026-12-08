#!/usr/bin/env bash
# Capture the demo transcript from the REAL CLI (no hand-edited output).
# Runs from inside a scratch dir with relative paths, so the transcript
# never contains the builder's absolute paths. The scanned host is the
# fleet-mixed fixture (synthetic, provenance in test/fixtures/).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH=/tmp/tvgate-demo
BIN="$SCRATCH/bin"
rm -rf "$SCRATCH"
mkdir -p "$BIN" "$ROOT/demo"
ln -sf "$ROOT/dist/cli.js" "$BIN/tvgate"
chmod +x "$ROOT/dist/cli.js"
cp -r "$ROOT/test/fixtures/fleet-mixed" "$SCRATCH/fleet-mixed"

export PATH="$BIN:$PATH"

OUT="$ROOT/demo/transcript.txt"
cd "$SCRATCH"
{
  echo "# tvgate demo - real CLI output"
  echo "# (init -> scan fleet-mixed -> check GATE FAIL -> playbook -> explain cve)"
  echo ""
  echo "$ tvgate init"
  tvgate init
  echo ""
  echo "$ tvgate scan fleet-mixed --as-of 2026-12-08"
  tvgate scan fleet-mixed --as-of 2026-12-08 || true
  echo ""
  echo "$ tvgate check --root fleet-mixed --as-of 2026-12-08"
  tvgate check --root fleet-mixed --as-of 2026-12-08 || echo "exit: $?"
  echo ""
  echo "$ tvgate playbook --os linux"
  tvgate playbook --os linux
  echo ""
  echo "$ tvgate explain cve"
  tvgate explain cve
} > "$OUT" 2>&1

echo "transcript written: $OUT ($(wc -l < "$OUT") lines)"
