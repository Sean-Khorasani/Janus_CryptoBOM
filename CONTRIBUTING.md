# Contributing to Janus CryptoBOM

Thanks for helping improve Janus CryptoBOM. Contributions of code, tests,
documentation, examples, packaging, threat-model review, and careful bug reports
are welcome.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Requirements:

- Go 1.26.12 (server)
- Rust 1.96.0 with `clippy` and `rustfmt` (agent)
- Node.js 22.x and npm (dashboard)
- PostgreSQL 16 for integration work (unit tests are hermetic)
- Optional: Docker Compose, Helm, protobuf compiler 3.21.x, ShellCheck

```sh
make server        # Go tests + server build
make agent         # Rust tests + release build
make ui            # dashboard production build
make test          # all three suites
make fmt-check     # gofmt + cargo fmt --check
make lint          # go vet + clippy + shellcheck
make doctor        # environment + repo hygiene check (tools, git identity, tracked artifacts, doc contracts)
make linux-gate    # full local gate on Linux (see Makefile)
```

`make doctor` runs `scripts/dev-doctor.sh`, which checks required and optional
toolchains, git identity and branch state, that internal planning docs and
generated artifacts are not tracked, Go formatting, and the docs/OpenAPI/runbook
contract scripts. It prints PASS/WARN/FAIL lines plus remediation hints and exits
non-zero on blocking problems. Optional pre-commit hooks (gofmt, `cargo fmt
--check`, docs/OpenAPI validation and a staged-change gitleaks scan) are defined
in `.pre-commit-config.yaml`; install them with `pre-commit install` after
installing pre-commit. Architectural decisions are recorded under
[`docs/adr/`](docs/adr/).

On Windows use `win-build.ps1` (bootstraps the toolchains under `.tools/`) or run
the underlying `go test`, `cargo test`, and `npm run build` commands directly.

## Guidelines

- Keep changes focused and small; include tests and documentation in the same
  change.
- Do not commit secrets, signing keys, tokens, private keys, runtime databases,
  local build directories, or internal/process notes.
- Keep public docs accurate: no fabricated capabilities, version numbers, or
  benchmark results. Derive versions from `VERSION.env` and publish reproducible
  measurements with hardware/load methodology.
- Preserve the safety model: passive discovery by default, signed migration
  commands, fail-closed config/secrets, tenant isolation, and no silent plaintext
  downgrade.
- Security fixes need a regression test and a note in `SECURITY.md`/release notes
  where appropriate.
- Update `CHANGELOG.md` for behavior/API/schema changes and update the OpenAPI /
  API reference when routes change.
- Keep protobuf descriptor checks green (`make proto-check`).

## Pull requests

1. Open an issue for major features or API/ABI changes.
2. Describe what changed, why, and how it was tested (commands/platform/backend).
3. Ensure the CI checks pass. Do not force-push shared branches.
4. By contributing you agree your contributions are licensed under the Apache
   License 2.0 (see [LICENSE](LICENSE)) and you have the right to submit them.
5. Sign off commits (`git commit -s`) to certify the Developer Certificate of
   Origin in [DCO](DCO).

See also [privacy notes](docs/PRIVACY.md), [accessibility statement](docs/ACCESSIBILITY.md),
[export-control notice](docs/EXPORT_CONTROL.md), and the
[DPA template](docs/DPA_TEMPLATE.md).

## Reporting security issues

Please use GitHub private vulnerability reporting as described in
[SECURITY.md](SECURITY.md) — never include vulnerability details in a public issue.