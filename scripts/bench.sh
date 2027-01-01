#!/usr/bin/env bash
# Reproducible Janus benchmark and accuracy harness (JT-079).
#
# Usage:
#   scripts/bench.sh              # server policy benchmark + agent offline scan throughput
#   scripts/bench.sh --accuracy   # detection benchmark + adversarial corpus metrics
# Options:
#   --out DIR                     # output directory (default: dist/benchmarks/<mode>)
#
# Every run records hardware, OS, toolchains and git commit metadata next to the
# raw command output so external reviewers can reproduce and compare results.
# Numbers are machine- and load-dependent; see docs/BENCHMARKS.md.

set -euo pipefail

MODE="bench"
OUT_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --accuracy)
      MODE="accuracy"
      shift
      ;;
    --out)
      if [ $# -lt 2 ]; then
        echo "error: --out requires a directory path" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    -h | --help)
      echo "Usage: $0 [--accuracy] [--out DIR]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1 (try --help)" >&2
      exit 2
      ;;
  esac
done

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -d "$HOME/.cargo/bin" ]; then
  PATH="$HOME/.cargo/bin:$PATH"
  export PATH
fi
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/benchmarks/$MODE}"
mkdir -p "$OUT_DIR"

GENERATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GIT_COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
if [ -n "$(git -C "$ROOT_DIR" status --porcelain 2>/dev/null | head -n 1)" ]; then
  GIT_DIRTY="dirty"
else
  GIT_DIRTY="clean"
fi
SOURCE_VERSION="$(sed -n 's/^JANUS_VERSION=//p' "$ROOT_DIR/VERSION.env" 2>/dev/null | head -n 1)"
OS_DESC="$(uname -srm 2>/dev/null || echo unknown)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
CPU_MODEL="$(awk -F: '/model name/ { gsub(/^[ \t]+/, "", $2); print $2; exit }' /proc/cpuinfo 2>/dev/null || true)"
if [ -z "$CPU_MODEL" ]; then
  CPU_MODEL="unknown"
fi
CPU_CORES="$(nproc 2>/dev/null || echo unknown)"
MEM_TOTAL="$(awk '/MemTotal/ { printf "%.1f GiB", $2 / 1048576 }' /proc/meminfo 2>/dev/null || echo unknown)"
GO_VERSION="$(go version 2>/dev/null || echo unavailable)"
RUST_VERSION="$(rustc --version 2>/dev/null || echo unavailable)"
CARGO_VERSION="$(cargo --version 2>/dev/null || echo unavailable)"
NODE_VERSION="$(node --version 2>/dev/null || echo unavailable)"

cat >"$OUT_DIR/metadata.txt" <<EOF
generated_at_utc=$GENERATED_AT
mode=$MODE
git_commit=$GIT_COMMIT
git_worktree=$GIT_DIRTY
source_version=$SOURCE_VERSION
os=$OS_DESC
arch=$ARCH
cpu_model=$CPU_MODEL
cpu_logical_cores=$CPU_CORES
memory_total=$MEM_TOTAL
go=$GO_VERSION
rustc=$RUST_VERSION
cargo=$CARGO_VERSION
node=$NODE_VERSION
EOF

if [ "$MODE" = "accuracy" ]; then
  echo "== Running detection accuracy corpora (curated, not field estimates) =="
  (
    cd "$ROOT_DIR/agent"
    cargo test --locked detection_benchmark::benchmark_by_language_and_detector -- --nocapture \
      >"$OUT_DIR/detection-benchmark.txt" 2>&1
    cargo test --locked detection_adversarial_benchmark::adversarial_policy_findings -- --nocapture \
      >"$OUT_DIR/adversarial-corpus.txt" 2>&1
  )
  grep -hE '^(=== Janus|-- by|cases=|  .*tp=)' \
    "$OUT_DIR/detection-benchmark.txt" "$OUT_DIR/adversarial-corpus.txt" \
    >"$OUT_DIR/accuracy.txt" || true
  python3 - "$OUT_DIR" "$GENERATED_AT" "$GIT_COMMIT" "$GIT_DIRTY" "$OS_DESC" "$CPU_MODEL" <<'PY'
import json
import pathlib
import re
import sys

out = pathlib.Path(sys.argv[1])
generated_at, commit, dirty, os_desc, cpu = sys.argv[2:7]
raw = (out / "accuracy.txt").read_text(encoding="utf-8", errors="replace")
corpora = []
for line in raw.splitlines():
    m = re.match(r"cases=(\d+) tp=(\d+) fp=(\d+) fn=(\d+) precision=([0-9.]+) recall=([0-9.]+)", line)
    if m:
        corpora.append({
            "cases": int(m.group(1)), "tp": int(m.group(2)), "fp": int(m.group(3)),
            "fn": int(m.group(4)), "precision": float(m.group(5)), "recall": float(m.group(6)),
        })
summary = {
    "generated_at_utc": generated_at, "commit": commit, "worktree": dirty,
    "os": os_desc, "cpu_model": cpu, "corpora": corpora,
    "note": "Curated in-repo corpora, not field precision/recall estimates.",
}
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
md = [
    "# Janus detection accuracy run",
    "",
    f"- Generated: {generated_at}",
    f"- Commit: `{commit}` ({dirty})",
    f"- OS: {os_desc}",
    f"- CPU: {cpu}",
    "- **Scope:** curated in-repo corpora (language/detector benchmark and adversarial",
    "  policy-finding corpus); these are regression-guard measurements, not field",
    "  precision/recall estimates on arbitrary repositories.",
    "",
    "## Metrics",
    "",
    "```",
    raw.strip(),
    "```",
    "",
    "Raw test output: `detection-benchmark.txt`, `adversarial-corpus.txt`.",
    "",
]
(out / "accuracy.md").write_text("\n".join(md), encoding="utf-8")
print(raw.strip())
print(f"\nWrote accuracy report to {out / 'accuracy.md'}")
PY
  exit 0
fi

echo "== Running Go server benchmarks =="
mapfile -t BENCH_PKGS < <(
  cd "$ROOT_DIR/server"
  grep -rl --include='*_test.go' 'func Benchmark' . \
    | xargs -n1 dirname | sort -u | sed 's|^\./|./|'
)
if [ "${#BENCH_PKGS[@]}" -eq 0 ]; then
  echo "error: no Go benchmark packages found" >&2
  exit 1
fi
(
  cd "$ROOT_DIR/server"
  OPENSSL_CONF="${OPENSSL_CONF:-/etc/ssl/openssl.cnf}" \
    go test -mod=readonly -run '^$' -bench . -benchmem -count=1 "${BENCH_PKGS[@]}" \
    2>&1 | tee "$OUT_DIR/server-bench.txt"
)

echo "== Running agent offline scan throughput benchmark =="
(
  cd "$ROOT_DIR/agent"
  cargo build --locked --release --bin janus-agent >/dev/null 2>&1
)
AGENT_BIN="$ROOT_DIR/agent/target/release/janus-agent"
if [ ! -x "$AGENT_BIN" ]; then
  echo "error: built agent binary not found at $AGENT_BIN" >&2
  exit 1
fi
CORPUS_DIR="$(mktemp -d "${TMPDIR:-/tmp}/janus-bench-corpus.XXXXXX")"
cleanup() { rm -rf -- "$CORPUS_DIR"; }
trap cleanup EXIT
mkdir -p "$CORPUS_DIR/app" "$CORPUS_DIR/tests" "$CORPUS_DIR/conf"
for i in $(seq 1 120); do
  printf 'package app\nimport "crypto/rsa"\nfunc gen%s() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }\n' "$i" \
    >"$CORPUS_DIR/app/service_$i.go"
  printf 'const h%s = crypto.createHash("md5");\nexport default h%s;\n' "$i" "$i" \
    >"$CORPUS_DIR/app/hash_$i.js"
  printf 'export const label%s = "RSA migration note";\n' "$i" \
    >"$CORPUS_DIR/app/label_$i.ts"
  printf 'package tests\nfunc t%s() { key := rsa.GenerateKey(rand.Reader, 2048); _ = key }\n' "$i" \
    >"$CORPUS_DIR/tests/key_${i}_test.go"
done
printf 'ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n' >"$CORPUS_DIR/conf/modern_nginx.conf"
CORPUS_FILES="$(find "$CORPUS_DIR" -type f | wc -l | tr -d ' ')"
: >"$OUT_DIR/agent-scan.txt"
for run in 1 2 3; do
  start_ns="$(date +%s%N)"
  set +e
  "$AGENT_BIN" check "$CORPUS_DIR" --format json --output "$OUT_DIR/agent-scan-run$run.json" \
    >"$OUT_DIR/agent-scan-run$run.log" 2>&1
  status=$?
  set -e
  end_ns="$(date +%s%N)"
  elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
  printf 'run=%s duration_ms=%s exit=%s corpus_files=%s\n' "$run" "$elapsed_ms" "$status" "$CORPUS_FILES" \
    | tee -a "$OUT_DIR/agent-scan.txt"
done

python3 - "$OUT_DIR" "$GENERATED_AT" "$GIT_COMMIT" "$GIT_DIRTY" "$OS_DESC" "$CPU_MODEL" "$CPU_CORES" "$MEM_TOTAL" <<'PY'
import json
import pathlib
import re
import statistics
import sys

out = pathlib.Path(sys.argv[1])
generated_at, commit, dirty, os_desc, cpu, cores, mem = sys.argv[2:9]
runs = []
for i in (1, 2, 3):
    raw = (out / f"agent-scan-run{i}.json").read_text(encoding="utf-8")
    report = json.loads(raw)
    runs.append({
        "duration_ms": None,
        "findings_total": report.get("findings_total"),
        "components_total": report.get("coverage", {}).get("components_total"),
        "source_files_scanned": report.get("coverage", {}).get("source_files_scanned"),
    })
scan_text = (out / "agent-scan.txt").read_text(encoding="utf-8")
for line in scan_text.splitlines():
    m = re.match(r"run=(\d+) duration_ms=(\d+) exit=(\d+) corpus_files=(\d+)", line)
    if m:
        idx = int(m.group(1)) - 1
        runs[idx]["duration_ms"] = int(m.group(2))
        runs[idx]["exit"] = int(m.group(3))
        runs[idx]["corpus_files"] = int(m.group(4))
durations = [r["duration_ms"] for r in runs if r["duration_ms"] is not None]
median_ms = int(statistics.median(durations)) if durations else 0
files = runs[0].get("corpus_files", 0) if runs else 0
files_per_sec = round(files / (median_ms / 1000.0), 1) if median_ms > 0 else 0
summary = {
    "generated_at_utc": generated_at, "commit": commit, "worktree": dirty,
    "os": os_desc, "cpu_model": cpu, "cpu_logical_cores": cores, "memory_total": mem,
    "agent_scan": {"runs": runs, "median_duration_ms": median_ms, "corpus_files": files, "files_per_second": files_per_sec},
}
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
server_out = (out / "server-bench.txt").read_text(encoding="utf-8", errors="replace").strip()
md = [
    "# Janus benchmark run",
    "",
    f"- Generated: {generated_at}",
    f"- Commit: `{commit}` ({dirty})",
    f"- OS: {os_desc}",
    f"- CPU: {cpu} ({cores} logical cores)",
    f"- Memory: {mem}",
    f"- Source version: `{pathlib.Path(out / 'metadata.txt').read_text(encoding='utf-8').split('source_version=')[1].splitlines()[0]}`",
    "",
    "## Go server benchmarks",
    "",
    "```",
    server_out,
    "```",
    "",
    "## Agent offline scan throughput",
    "",
    f"- Corpus: {files} generated source/config files (Go/JS/TS/test/config mix)",
    f"- Runs: {len(runs)}; median participant duration: {median_ms} ms ({files_per_sec} files/s)",
    f"- JSON findings per run: {[r['findings_total'] for r in runs]}",
    "",
    "```",
    scan_text.strip(),
    "```",
    "",
    "Hardware- and load-dependent; see docs/BENCHMARKS.md for methodology and limits.",
    "",
]
(out / "report.md").write_text("\n".join(md), encoding="utf-8")
print(f"\nWrote benchmark report to {out / 'report.md'}")
PY
