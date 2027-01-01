#!/usr/bin/env bash
# Janus CryptoBOM CI Runner
# Usage: ./scripts/janus-ci.sh [path] [--fail-on critical|high|medium|low|info|any]
#
# Produces a SARIF 2.1.0 report (for GitHub code scanning / CI gates), a JSON
# report with negative-evidence coverage details, and a CycloneDX CBOM in
# OUTPUT_DIR. Exits non-zero when a finding meets the --fail-on severity.

set -euo pipefail

SCAN_PATH="."
FAIL_LEVEL="critical"
while [ $# -gt 0 ]; do
  case "$1" in
    --fail-on)
      if [ $# -lt 2 ]; then
        echo "error: --fail-on requires a severity value" >&2
        exit 2
      fi
      FAIL_LEVEL="$2"
      shift 2
      ;;
    --fail-on=*)
      FAIL_LEVEL="${1#*=}"
      shift
      ;;
    -h | --help)
      echo "Usage: $0 [path] [--fail-on critical|high|medium|low|info|any]"
      exit 0
      ;;
    *)
      SCAN_PATH="$1"
      shift
      ;;
  esac
done

case "$FAIL_LEVEL" in
  critical | high | medium | low | info | any) ;;
  *)
    echo "error: invalid --fail-on value: $FAIL_LEVEL (expected critical|high|medium|low|info|any)" >&2
    exit 2
    ;;
esac

JANUS_BIN="${JANUS_BIN:-janus-agent}"
OUTPUT_DIR="${OUTPUT_DIR:-janus-ci-output}"
mkdir -p "$OUTPUT_DIR"

echo "=== Janus CryptoBOM CI Scan ==="
echo "Scan path: $SCAN_PATH"
echo "Fail level: $FAIL_LEVEL"
echo ""

echo "[1/3] Running cryptographic discovery scan (SARIF + JSON coverage)..."
set +e
"$JANUS_BIN" check "$SCAN_PATH" \
  --format sarif \
  --output "$OUTPUT_DIR/janus-findings.sarif" \
  --fail-on "$FAIL_LEVEL" \
  2>&1 | tee "$OUTPUT_DIR/janus-scan.log"
SCAN_STATUS=${PIPESTATUS[0]}
set -e
if [ ! -s "$OUTPUT_DIR/janus-findings.sarif" ]; then
  echo "error: SARIF report was not written" >&2
  exit 1
fi
# JSON report includes the negative-evidence coverage summary. `check` exits
# non-zero when findings exist, which is expected here because the gate is
# decided from the SARIF run above.
"$JANUS_BIN" check "$SCAN_PATH" \
  --format json \
  --output "$OUTPUT_DIR/janus-check.json" >/dev/null 2>&1 || true

echo "[2/3] Generating CycloneDX CBOM..."
if ! "$JANUS_BIN" check "$SCAN_PATH" \
  --format cyclonedx \
  --output "$OUTPUT_DIR/janus-cbom.json" >/dev/null 2>&1; then
  # `check` exits 1 when findings exist; the CBOM file is written regardless.
  if [ ! -s "$OUTPUT_DIR/janus-cbom.json" ]; then
    echo "error: failed to generate CycloneDX CBOM" >&2
    exit 1
  fi
fi

echo "[3/3] Summarizing..."
CRITICAL=$(grep -c '"level": "error"' "$OUTPUT_DIR/janus-findings.sarif" 2>/dev/null || true)
HIGH=$(grep -c '"level": "warning"' "$OUTPUT_DIR/janus-findings.sarif" 2>/dev/null || true)
CRITICAL=${CRITICAL:-0}
HIGH=${HIGH:-0}

echo ""
echo "=== Scan Summary ==="
echo "Critical findings: $CRITICAL"
echo "High findings: $HIGH"
echo "SARIF report: $OUTPUT_DIR/janus-findings.sarif"
echo "Coverage JSON report: $OUTPUT_DIR/janus-check.json"
echo "CBOM report: $OUTPUT_DIR/janus-cbom.json"
echo "Scan log: $OUTPUT_DIR/janus-scan.log"

if [ "$SCAN_STATUS" -ne 0 ]; then
  echo "Compliance gate FAILED: findings at or above '$FAIL_LEVEL'"
  exit 1
fi

echo "Compliance gate PASSED"
exit 0
