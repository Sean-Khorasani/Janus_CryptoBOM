# ADR 0004: Detection engine — regex/structural core with a phased AST/dataflow roadmap

- Status: Proposed (roadmap)
- Date: 2027-01-01
- Related: JT-029 discovery quality, JT-048 safe remediation recipes

## Context

The agent's static source detector currently combines:

1. **Line-oriented regex/token patterns** on comment- and string-stripped text for
   algorithm identifiers (`RSA`, `MD5`, `ECDH`, `X25519`, `ML-KEM`, ...), with
   confidence floors and test-path classification (`test-only` inventory status);
2. **String-literal API idioms** (`Cipher.getInstance("RSA")`,
   `crypto.createHash('md5')`, `hashlib.new("sha1")`, ...) gated on an API-context
   regex on the same line;
3. **Directive-aware structural parsers** for nginx, sshd_config and openssl.cnf
   (PQC/hybrid-group aware, higher confidence, authoritative for those formats);
4. **Dependency-manifest, binary (PE/ELF/Mach-O) and optionally network/runtime**
   collectors;
5. **Side-channel heuristics** (branch/compare patterns) with inline suppression
   (`// janus:ignore`, `// janus:ignore-next-line`), shared baseline fingerprints
   (`.janusbaseline` generated with `janus-agent baseline`) and server-side
   baseline entries with expiry/revocation.

This architecture is deterministic, offline-capable, fast and explainable, and is
gated by two curated Rust corpora (`detection_benchmark` for component-level
quantum-vulnerability detection by language/detector and
`detection_adversarial_benchmark` for policy-finding parity across test paths,
localization/string noise, comments/docs, modern/hybrid configs and inline
suppression). Both are **curated corpora, not field precision/recall estimates**:
a clean 1.0/1.0 result on authored cases demonstrates regression safety, not
real-world accuracy on arbitrary repositories.

Residual limits are known:

- Regex matching cannot distinguish which overload/config object flows into a call
  (for example `Cipher.getInstance(envVar)` versus a constant weak transformation),
  or whether a crypto call is reachable from shipped code.
- Cross-file wrappers and framework-specific configuration (Java Spring, Node
  TLS options, Python cryptography backends, .NET DI) dilute line-level recall and
  produce avoidable review noise.
- Test/example/localization noise needs continuous curation as new repository
  conventions appear.
- Remediation transforms for source code need syntax-aware edits (JT-048), which
  line-based patching cannot provide safely.

## Decision

Keep the regex/structural engine as the default, deterministic, low-dependency
detector and evolve it in phases rather than replacing it with an LLM or a single
large parser dependency. Any phase that ships must have golden fixtures, a
performance budget and an honest update to the public capability maturity table.

### Phase 1 — Semantic context without full parsing (ongoing)

- Maintain and extend the curated adversarial corpus; every false positive fixed in
  the field becomes a regression case (test paths, localization strings, snake_case
  identifiers, documentation samples, example/demo trees, generated bundles).
- Treat test-path matches as `test-only` inventory and never emit policy findings
  for them (already enforced; components remain visible for inventory context).
- Expand cross-format directive support where it is deterministic and bounded
  (nginx, sshd_config, openssl.cnf today; Kubernetes Ingress/TLS manifests and
  Dockerfile/Compose TLS directives are candidates with fixtures first).
- Keep line-scoped API-context gating and require a call/module separator for
  lowercase algorithm tokens (`rsa.`, `rsa::`) so object keys and labels do not
  fire.

### Phase 2 — tree-sitter multi-language AST extraction (proposed)

- Introduce an optional `ast` feature (compiled into release agent binaries where
  binary size/perf budgets allow) using tree-sitter grammars for Go, Rust,
  JavaScript/TypeScript, Python, Java and C/C++.
- Extract **call sites and imports** (`crypto.createHash`, `Cipher.getInstance`,
  `ecdsa.SignASN1`, `hashlib.new`, `EVP_*`, ...) with resolved argument literals
  where the argument is a compile-time constant, and constant propagation for
  simple local assignments (`const algo = 'md5'; createHash(algo)`).
- Suppress regex hits that the AST proves are comments, type-only imports, or
  unreachable type definitions.
- Output remains the same `CbomComponent`/`CryptoAlgorithm` contract with a new
  provenance `source_tool` label (for example `janus-source-scanner/ast`), and
  confidence placed above regex matches but below directive/context-confirmed
  detections.
- Gate: golden AST fixtures per language; no regression on the existing regex
  corpora; scan-time and binary-size budgets measured in CI; feature disabled
  cleanly when a grammar is unavailable.

### Phase 3 — bounded dataflow and configuration resolution (proposed)

- Intra-procedural def-use tracking for crypto API parameters (algorithm,
  key size, mode, curve, TLS version) and cross-file resolution of simple constant
  wrappers/imports.
- Environment-variable / configuration-file resolution where a literal default is
  visible (for example a Java `Security.setProperty` or Node `tls.createSecureContext`
  options object), reporting both the observed value and provenance.
- Constant-time/side-channel checks upgraded to AST comparisons (distinguish
  `subtle.ConstantTimeCompare`/`hmac.Equal`/`crypto.timingSafeEqual` from `==`),
  replacing the line-regex heuristics for supported languages while keeping the
  regex fallback.
- Never claim runtime reachability purely from static analysis; keep the existing
  conservative `reachable: false` default unless evidence proves otherwise.

### Phase 4 — compiler-aware remediation (depends on JT-048)

- Versioned, signed recipes keyed by finding class, with preconditions, AST-based
  transforms, validation suites (parse/build/unit/integration) and rollback.
- Generated patches carry provenance and require human approval; source-code
  findings produce validated pull requests rather than blind edits.

## Guardrails

- **Honest metrics:** published numbers must state corpus size, category breakdown
  and that they are curated-corpus measurements; field precision/recall requires a
  separately labeled blind corpus (see `docs/RESEARCH.md`).
- **Deterministic by default:** scanning stays offline and never sends source to an
  LLM; LLM analysis remains server-side and admin-initiated.
- **Suppression is auditable:** inline markers, `.janusbaseline` fingerprints and
  server-side baseline entries (expiry + revocation + audit log) are all visible
  and reversible.
- **Noisy rules ship off:** high-FP rules need context gating or a test-path
  classification before default enablement.
- **Performance budget:** the agent's passive scan must remain bounded on large
  monorepos; AST/parsing work must respect file-size caps, cancellation checkpoints
  and the incremental scan cache.

## Reproducing the current benchmark suites

```bash
cd agent
cargo test detection_benchmark::benchmark_by_language_and_detector -- --nocapture
cargo test detection_adversarial_benchmark::adversarial_policy_findings -- --nocapture
```

The adversarial suite drives the full `policy::assess` path used by
`janus-agent check` and daemon telemetry, so test-path classification and
localization/identifier noise regressions fail CI.
