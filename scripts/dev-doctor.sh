#!/usr/bin/env bash
# Janus developer environment and repository hygiene doctor (JT-076).
#
# Usage:
#   scripts/dev-doctor.sh [--skip-contracts]
#
# Checks local toolchains, git identity, tracked generated/internal files,
# formatting and documentation contract scripts. Prints actionable remediation
# commands and exits non-zero when a blocking problem is found.
#
# Never prints or asks for secrets; secret scanning is handled by gitleaks
# (pre-commit hook `secret-scan`) and the repository security workflow.

set -uo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SKIP_CONTRACTS=0
case "${1:-}" in
  --skip-contracts)
    SKIP_CONTRACTS=1
    ;;
  -h | --help)
    echo "Usage: $0 [--skip-contracts]"
    exit 0
    ;;
  "")
    ;;
  *)
    echo "error: unknown argument: $1 (try --help)" >&2
    exit 2
    ;;
esac

if [ -d "$HOME/.cargo/bin" ]; then
  PATH="$HOME/.cargo/bin:$PATH"
  export PATH
fi

FAILURES=0
WARNINGS=0
pass() { printf 'PASS  %s\n' "$1"; }
warn() {
  printf 'WARN  %s\n' "$1"
  WARNINGS=$((WARNINGS + 1))
}
fail() {
  printf 'FAIL  %s\n' "$1"
  FAILURES=$((FAILURES + 1))
}

printf 'Janus dev doctor (%s)\n\n' "$ROOT_DIR"

# --- Toolchains -------------------------------------------------------------
for tool in git go cargo rustc node npm python3 make; do
  if command -v "$tool" >/dev/null 2>&1; then
    case "$tool" in
      go) pass "go present: $(go version)" ;;
      cargo) pass "cargo present: $(cargo --version)" ;;
      rustc) pass "rustc present: $(rustc --version)" ;;
      node) pass "node present: $(node --version)" ;;
      npm) pass "npm present: $(npm --version)" ;;
      python3) pass "python3 present: $(python3 --version 2>&1)" ;;
      *) pass "$tool present" ;;
    esac
  else
    fail "missing required tool: $tool"
  fi
done
for optional in protoc shellcheck gitleaks pre-commit; do
  if command -v "$optional" >/dev/null 2>&1; then
    pass "optional tool present: $optional"
  else
    warn "optional tool not found: $optional (some hooks/checks will be skipped locally)"
  fi
done

# --- Git identity and branch state -----------------------------------------
GIT_NAME="$(git -C "$ROOT_DIR" config user.name 2>/dev/null || true)"
GIT_EMAIL="$(git -C "$ROOT_DIR" config user.email 2>/dev/null || true)"
if [ -n "$GIT_NAME" ] && [ -n "$GIT_EMAIL" ]; then
  pass "git identity configured: $GIT_NAME <$GIT_EMAIL>"
else
  fail "git identity missing; configure git config user.name and user.email"
fi
BRANCH="$(git -C "$ROOT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
if [ "$BRANCH" = "HEAD" ]; then
  warn "detached HEAD; checkout a branch before committing"
else
  pass "current branch: $BRANCH"
fi
DIRTY_LINES="$(git -C "$ROOT_DIR" status --porcelain 2>/dev/null | grep -cv '^??' || true)"
UNTRACKED_LINES="$(git -C "$ROOT_DIR" status --porcelain 2>/dev/null | grep -c '^??' || true)"
if [ "${DIRTY_LINES:-0}" = "0" ]; then
  pass "no modified tracked files"
else
  warn "$DIRTY_LINES modified tracked file(s); keep commits focused and stage explicit paths only"
fi
if [ "${UNTRACKED_LINES:-0}" != "0" ]; then
  warn "$UNTRACKED_LINES untracked path(s); inspect 'git status --short' before staging"
fi

# --- Tracked-file hygiene ---------------------------------------------------
if git -C "$ROOT_DIR" rev-parse --git-dir >/dev/null 2>&1; then
  TRACKED="$(git -C "$ROOT_DIR" ls-files)"
  BAD_TRACKED="$(printf '%s\n' "$TRACKED" | grep -E '(^|/)(MASTER_TASKS\.md|TASKS\.md|IMPLEMENTATION_PLAN\.md|JOURNAL\.md)$|^docs/(analysis|funding-opportunities)/' || true)"
  if [ -n "$BAD_TRACKED" ]; then
    fail "internal/local planning docs are tracked; remove them from the index: $(printf '%s' "$BAD_TRACKED" | tr '\n' ' ')"
  else
    pass "no internal planning docs tracked"
  fi
  BAD_ARTIFACTS="$(printf '%s\n' "$TRACKED" | grep -E '\.(o|a|so|dylib|dll|exe|sqlite3|db)$|(^|/)(node_modules|target|dist|\.tools|bin)/' || true)"
  if [ -n "$BAD_ARTIFACTS" ]; then
    fail "generated/binary artifacts are tracked: $(printf '%s' "$BAD_ARTIFACTS" | head -n 5 | tr '\n' ' ')"
  else
    pass "no generated/build artifacts tracked"
  fi
  LARGE_TRACKED=""
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    size="$(wc -c <"$ROOT_DIR/$path" 2>/dev/null || echo 0)"
    if [ "$size" -gt 5242880 ]; then
      LARGE_TRACKED="$LARGE_TRACKED $path(${size}B)"
    fi
  done <<EOF
$(printf '%s\n' "$TRACKED" | grep -vE '^(docs/images/|press/|website/static/)' || true)
EOF
  if [ -n "$LARGE_TRACKED" ]; then
    warn "tracked file(s) larger than 5 MiB (confirm binary/image intent):$LARGE_TRACKED"
  else
    pass "no unexpectedly large tracked files (>5 MiB)"
  fi
else
  warn "not a git checkout; skipping tracked-file hygiene checks"
fi

# --- Formatting and contracts ----------------------------------------------
if command -v gofmt >/dev/null 2>&1; then
  UNFORMATTED="$(gofmt -l "$ROOT_DIR/server" 2>/dev/null || true)"
  if [ -n "$UNFORMATTED" ]; then
    fail "Go files need gofmt: $(printf '%s' "$UNFORMATTED" | tr '\n' ' ')"
  else
    pass "Go formatting clean (gofmt)"
  fi
fi

if [ "$SKIP_CONTRACTS" = "0" ]; then
  if command -v python3 >/dev/null 2>&1; then
    for script in verify-claims.py verify-openapi-routes.py verify-alert-runbooks.py; do
      if [ -f "$ROOT_DIR/scripts/$script" ]; then
        if python3 "$ROOT_DIR/scripts/$script" >/dev/null 2>&1; then
          pass "$script"
        else
          fail "$script failed; run: python3 scripts/$script"
        fi
      fi
    done
  else
    warn "python3 unavailable; skipped docs/OpenAPI/runbook contract checks"
  fi
fi

# --- Pre-commit setup -------------------------------------------------------
if [ -f "$ROOT_DIR/.pre-commit-config.yaml" ]; then
  pass ".pre-commit-config.yaml present"
  if command -v pre-commit >/dev/null 2>&1; then
    if [ -f "$ROOT_DIR/.git/hooks/pre-commit" ] || git -C "$ROOT_DIR" config --get core.hooksPath >/dev/null 2>&1; then
      pass "git pre-commit hook installed"
    else
      warn "pre-commit hooks not installed; run: pre-commit install"
    fi
  else
    warn "install pre-commit to run local format/secret/docs hooks automatically"
  fi
else
  fail ".pre-commit-config.yaml missing"
fi

# --- Summary ----------------------------------------------------------------
printf '\nSummary: %d failure(s), %d warning(s)\n' "$FAILURES" "$WARNINGS"
if [ "$FAILURES" -gt 0 ]; then
  printf 'Next steps: fix FAIL items above, then rerun make doctor.\n'
  exit 1
fi
printf 'Remediation reminders: run pre-commit install; keep internal planning docs and credentials out of tracked files; rotate any locally exposed credentials outside the repository.\n'
exit 0
