# Benchmarks and detection accuracy

Janus publishes a reproducible local benchmark harness so reviewers can rerun
the same measurements on their own hardware instead of trusting headline
numbers. Outputs are written under `dist/benchmarks/` (git-ignored) and every
run records OS, CPU, memory, toolchain versions, source version and git commit
alongside the raw command output.

| Target | What it runs | Output directory |
|---|---|---|
| `make bench` | Go server `BenchmarkAssess` (`-benchmem`) and an offline `janus-agent check --format json` scan of a generated 481-file corpus (3 timed runs, median reported) | `dist/benchmarks/bench/` |
| `make accuracy` | Agent detection benchmark (`detection_benchmark::benchmark_by_language_and_detector`) and adversarial policy-finding corpus (`detection_adversarial_benchmark::adversarial_policy_findings`) | `dist/benchmarks/accuracy/` |

Each directory contains `metadata.txt`, raw command outputs, `summary.json`
and a human-readable `report.md` (bench) or `accuracy.md` (accuracy).

## Method

### Server policy assessment (`make bench`)

`server/internal/policy/assess_bench_test.go` runs `policy.Assess` on a
200-component synthetic payload (RSA-2048, ECDSA, AES-256-GCM, ML-KEM-768 and
SHA-1 components; OSV network lookup disabled) and reports `ns/op`, `B/op`
and `allocs/op` with `go test -bench . -benchmem -count=1`. This is the hottest
CPU path on telemetry ingest.

### Agent offline scan throughput (`make bench`)

`scripts/bench.sh` builds the release agent, generates a temporary corpus of
481 small files (120 Go files with RSA keygen calls, 120 JavaScript files with
MD5 `createHash`, 120 TypeScript localization-label files containing the word
RSA in strings, 120 `*_test.go` files with RSA calls and one modern TLS 1.3 +
hybrid config), runs `janus-agent check --format json --output ...` three times
and reports every duration plus the median. The JSON report also shows what was
found (expected: only the 240 non-test source findings, with test paths and
localization labels clean) and the negative-evidence coverage counts.

### Detection accuracy (`make accuracy`)

Two curated Rust test corpora are executed with `--nocapture` and their
metrics captured verbatim:

1. **Language/detector benchmark** (`detection_benchmark` in
   `agent/src/discovery/source.rs`): 18 labeled cases spanning Go, Rust,
   JavaScript/TypeScript, Python, JVM, native C, and config formats (nginx,
   sshd_config, openssl.cnf), including PQC hybrid true negatives. Reports
   precision/recall overall, by language and by detector.
2. **Adversarial policy-finding corpus** (`detection_adversarial_benchmark`):
   20 cases driven through the full `policy::assess` path (the same path used
   by `janus-agent check` and daemon telemetry) across hard true positives,
   config directives, test paths, localization/identifier noise, comments/docs,
   modern/PQC configs and inline suppression. Reports per-category and overall
   precision/recall.

Both corpora are **curated, author-labeled regression suites**, not field
measurements: a 1.000/1.000 result demonstrates that known regression classes
are covered and remaining fixed, and that test fixtures and obvious false
positive classes stay clean. They do not estimate precision/recall on arbitrary
real-world repositories; a blind, labeled real-repository study remains future
work (see the open research items in `ROADMAP.md`).

## Reference run

Illustrative single-machine result (numbers are hardware- and load-dependent;
rerun `make bench` and `make accuracy` to compare on your own system):

- Environment: WSL2 Linux 6.18.33.1-microsoft-standard-WSL2 x86_64, 12th Gen
  Intel(R) Core(TM) i9-12900K (16 logical cores), 23.5 GiB RAM, Go 1.26.12,
  rustc 1.96.0, Node.js v22.23.2, commit `18e266f`.
- `BenchmarkAssess-16`: ~14,900 iterations, ~80,260 ns/op, ~55,663 B/op,
  1,208 allocs/op (runs vary by a few percent; two measurements were
  80,260 and 80,648 ns/op).
- Agent offline scan throughput: median 34 ms for 481 files (~14,100 files/s),
  240 findings (120 Go RSA + 120 JS MD5); test-path and localization files
  produced no findings. First run included warm-up overhead (54 ms).
- Detection accuracy: language/detector corpus 18 cases, 12 true positives,
  0 false positives, 0 false negatives (precision 1.000, recall 1.000);
  adversarial corpus 20 cases, 8 true positives, 0 false positives, 0 false
  negatives (precision 1.000, recall 1.000). Curated corpora only.

## Reproducing

```bash
git checkout <commit>
make bench      # dist/benchmarks/bench/report.md
make accuracy   # dist/benchmarks/accuracy/accuracy.md
```

Requirements: Linux/WSL with Go, Rust/Cargo, Python 3 and `make` (the bench
script uses `date +%s%N`, `/proc/cpuinfo` and `nproc` for metadata). On
Windows, run the script from WSL or invoke the underlying commands directly
(`go test -run '^$' -bench . -benchmem ./internal/policy/` in `server/`, and
`cargo test --locked detection_benchmark::benchmark_by_language_and_detector --
--nocapture` in `agent/`). For CI regression gating, the same Rust corpora run
as normal `cargo test` assertions (false positives must stay at zero and
recall thresholds must hold), and `server/internal/policy` benchmarks remain
available for release evidence.

## Limits and honest claims

- No field precision/recall or competitor numbers are claimed here.
- The generated scan corpus is synthetic and small; it exercises the agent's
  CLI, JSON report and coverage accounting rather than serving as a 5k/50k
  agent load test.
- Memory, CPU frequency scaling, virtualized I/O and background load change
  absolute numbers; compare runs collected on the same machine.
