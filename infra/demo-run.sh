#!/usr/bin/env bash
# Populate one scan through the running compose stack, then print the console URL.
#
# Prereq:  docker compose --profile apps up -d --build   (all services healthy)
#
# This is the operator-driven demo path: there is no autonomous squad worker yet
# (the Python service images are long-running placeholders), so we drive the scan
# with the scanner + run_scan CLIs the same way the Phase-6 E2E does.
#
# NOTE: `set -e` is deliberately OFF. A playbook whose oracle does not confirm exits 1
# (clean "control held") and must NOT abort the sweep; only genuine execution errors
# (exit >= 2) fail the script. We handle every exit code explicitly below.
set -uo pipefail
cd "$(dirname "$0")"
DC="docker compose"
TARGET="${DEMO_TARGET:-http://juice-shop:3000}"

# Use the built venv interpreters directly — never `uv run` at runtime (it would try to
# sync the dev dependency group from PyPI on every exec, breaking offline/air-gapped runs).
SCANNER_PY="/app/scanner/.venv/bin/python"
AGENTS_PY="/app/agents/.venv/bin/python"

echo "== recon (scanner -> graph) =="
if OUT=$($DC exec -T scanner "$SCANNER_PY" -m src.scan_target --target "$TARGET" 2>&1); then
  printf '%s\n' "$OUT"
else
  rc=$?
  printf '!! Scanner FAILED (exit %d):\n%s\n' "$rc" "$OUT" >&2
  exit 1
fi

SCAN=$(printf '%s\n' "$OUT" | grep -oE 'SCAN [0-9a-f-]{36}' | head -n1 | awk '{print $2}')
if [[ ! "$SCAN" =~ ^[0-9a-f-]{36}$ ]]; then
  echo "!! no valid scan UUID captured from scanner output" >&2
  exit 1
fi

echo
echo "Open the console NOW to watch live: http://localhost:3001/?scan=$SCAN"
echo
echo "== attaching attacks (scan $SCAN) =="

attached=0
clean=0
fail=0
for PB in bola-cross-tenant sqli-auth-bypass path-traversal cred-default dependency-vuln; do
  if POUT=$($DC exec -T -e DEMO_TARGET_HOST="$TARGET" agents "$AGENTS_PY" -m src.run_scan \
             --mode direct --target "$TARGET" --playbook "$PB" --scan-id "$SCAN" 2>&1); then
    rc=0
  else
    rc=$?
  fi
  case "$rc" in
    0)
      verdict=$(printf '%s\n' "$POUT" | grep -oE 'oracle .* -> (pass|inconclusive)' | head -n1)
      echo "  attached $PB${verdict:+  [$verdict]}"
      attached=$((attached + 1))
      ;;
    1)
      echo "  clean (oracle did not confirm — control held): $PB"
      clean=$((clean + 1))
      ;;
    *)
      echo "  FAILED $PB (exit $rc):" >&2
      printf '%s\n' "$POUT" | tail -n 20 >&2
      fail=$((fail + 1))
      ;;
  esac
done

echo
echo "Summary: attached=$attached clean=$clean failed=$fail"

# Close out the SHARED scan lifecycle once, at the end of the sweep (MED-05): individual
# attached run_scan runs deliberately do not set 'done' on a scan they didn't create.
if $DC exec -T agents "$AGENTS_PY" -m src.run_scan --finalize "$SCAN"; then
  echo "scan $SCAN marked done"
else
  echo "!! failed to finalize shared scan status for $SCAN" >&2
  exit 1
fi

echo "Kill-Chain Console (LIVE): http://localhost:3001/?scan=$SCAN"
echo "Report JSON:               http://localhost:8080/scans/$SCAN/report"

# Fail loudly if any playbook hit a real execution error, so CI/demo scripts surface it;
# oracle negative controls (exit 1 -> clean) are normal and do not fail the run.
if [ "$fail" -gt 0 ]; then
  exit 1
fi
