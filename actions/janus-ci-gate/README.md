# Janus CryptoBOM CI Gate GitHub Action

Composite action that fails a workflow when cryptographic risk is found. It
works in two modes:

- **`scan` (default):** runs `scripts/janus-ci.sh` (janus-agent static,
  dependency and binary scan) on the workspace, producing SARIF, coverage JSON
  and a CycloneDX CBOM, and fails when findings meet `fail-on`.
- **`api`:** checks a running Janus server (`/api/health`, `/api/overview`,
  `/api/findings?status=open&severity_gte=N`), fails if health is not `ok`, the
  readiness score is below `min-readiness`, or open findings exist at or above
  `severity`, and writes a markdown summary plus JSON report.

## Usage

Scan mode (requires a `janus-agent` binary on PATH or `agent-bin`):

```yaml
jobs:
  crypto-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Sean-Khorasani/Janus_CryptoBOM/actions/janus-ci-gate@main
        with:
          mode: scan
          path: .
          fail-on: high
          output-dir: janus-ci-output
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: janus-ci-output/janus-findings.sarif
```

API posture gate mode:

```yaml
jobs:
  posture-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: Sean-Khorasani/Janus_CryptoBOM/actions/janus-ci-gate@main
        with:
          mode: api
          url: ${{ vars.JANUS_URL }}
          token: ${{ secrets.JANUS_API_TOKEN }}
          severity: high
          min-readiness: 80
          json-output: janus-gate.json
```

## Inputs and outputs

| Input | Default | Description |
|---|---|---|
| `mode` | `scan` | `scan` or `api`. |
| `path` | `.` | Workspace path to scan. |
| `fail-on` | `critical` | Local scan severity gate (`any`, `info`, `low`, `medium`, `high`, `critical`). |
| `agent-bin` | `janus-agent` | janus-agent binary path/name. |
| `output-dir` | `janus-ci-output` | Output directory for SARIF/CBOM. |
| `url` | `""` | Janus server URL for `api` mode. |
| `token` | `""` | Bearer JWT or `jn_` API token for `api` mode. |
| `severity` | `critical` | Open-finding severity threshold for `api` mode. |
| `min-readiness` | `-1` | Minimum `readiness_score` (`-1` disables). |
| `timeout` | `30` | HTTP timeout seconds. |
| `step-summary` | `true` | Append markdown summary to `GITHUB_STEP_SUMMARY`. |
| `json-output` | `""` | Optional path for the JSON gate report. |

Outputs: `sarif-path`, `cbom-path` (scan mode); `findings-count`,
`readiness-score`, `passed` (api mode).

The Python gate script can also run standalone:

```bash
JANUS_URL=https://janus.example.com JANUS_TOKEN=... \
  python3 actions/janus-ci-gate/janus_ci_gate.py --severity high --min-readiness 80
```

## Tests

```bash
python3 -B -m unittest discover -s actions/janus-ci-gate/tests -v
```
