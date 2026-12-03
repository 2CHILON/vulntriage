#!/bin/bash
# Repository hygiene checks. Run locally with: bash scripts/repo-hygiene.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
fail=0
bad() { echo "FAIL: $1"; fail=1; }

# 1. .env must not be tracked
if git ls-files --error-unmatch .env >/dev/null 2>&1; then
  bad ".env is tracked"
fi

# 2. no compiled binaries tracked
bins=$(git ls-files | grep -E '^orchestrator/orchestrator$|\.(exe|dll|so|dylib)$' || true)
if [ -n "$bins" ]; then
  echo "$bins"
  bad "compiled binaries are tracked"
fi

# 3. workflows must not use forbidden triggers, secrets or the repo token (comment lines are ignored)
# Only flag actual usage, not descriptions or error messages
hits=$(git grep -nIE '\$\{\{ *secrets\.|GITHUB_TOKEN|pull_request_target|workflow_run' -- .github/workflows \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
  | grep -v 'echo' \
  | grep -v '- name:' \
  | grep -v 'ERROR:' || true)
if [ -n "$hits" ]; then
  echo "$hits"
  bad "workflows reference forbidden triggers, secrets or the repo token"
fi

# 4. only the four allowed actions
bad_uses=$(git grep -hIE '^[[:space:]-]*uses:' -- .github/workflows \
  | sed -E "s/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]*#.*$//; s/[\"']//g" \
  | grep -vE '^(actions/checkout@v4|actions/setup-go@v5|actions/setup-python@v5|actions/upload-artifact@v4)$' || true)
if [ -n "$bad_uses" ]; then
  echo "$bad_uses"
  bad "workflows use actions outside the allowed list"
fi

# 5. secret-shaped strings anywhere in tracked files (file names only, never the matched text)
files=$(git grep -lIE 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ|PRIVATE KE[Y]-----' || true)
if [ -n "$files" ]; then
  echo "$files"
  bad "secret-shaped strings found in the files above"
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "All hygiene checks passed."