# Phase 6 – GitHub Actions CI and Security Scanning

## Overview

Phase 6 implements two GitHub Actions workflows that automate testing, code quality checks, and security scanning for VulnTriage.

The system follows strict security rules:
- **No secrets or tokens** in workflows or logs
- **Mock LLM provider** in CI (all analyses are placeholders)
- **Dry-run only** for GitHub issues (zero API calls, preview only)
- **Action pinning** to major version tags (actions/checkout@v4, actions/setup-go@v5, etc.)
- **Top-level permissions: contents: read** in every workflow
- **Concurrency groups** with cancel-in-progress for pull requests

## Workflows

### 1. CI Workflow (`.github/workflows/ci.yml`)

**Triggers:** Pull requests and pushes to `main`

**Required checks** (after first successful run):
- `CI / go` – Go formatting, vet, tests
- `CI / python` – Python linting (ruff), pytest
- `CI / docker-build` – Docker image builds and compose validation
- `CI / repo-hygiene` – Security and repo state checks

**Job details:**

#### `go` job
- Checks formatting with `gofmt -l .`; fails if any file is unformatted
- Runs `go vet ./...`
- Runs `go test ./... -count=1`
- Uses `actions/setup-go@v5` with go-version-file and caching

#### `python` job
- Installs dev dependencies: `pip install -r requirements-dev.txt`
- Runs `ruff check .` for code style
- Runs `pytest -q`
- Uses `actions/setup-python@v5` with Python 3.12 and caching

#### `docker-build` job
- Builds both service images (no push)
- Validates compose config: `docker compose -f deploy/docker-compose.yml config -q`

#### `repo-hygiene` job
- Fails if `.env` is tracked in git
- Fails if compiled binaries (orchestrator, .exe, .dll, .so, .dylib) are tracked
- Validates workflow actions are only the four allowed: checkout, setup-go, setup-python, upload-artifact
- Scans for secret patterns: AWS keys, GitHub tokens, API keys, JWT, private keys
- Verifies no `secrets.` or `GITHUB_TOKEN` references in workflows

### 2. Security Scan Workflow (`.github/workflows/security-scan.yml`)

**Triggers:** Pull requests, manual (`workflow_dispatch`), and weekly schedule (Sundays at 2 AM UTC)

**Single job: `scan`**

**Steps:**
1. Checkout with `persist-credentials: false`
2. Create `.env` from `.env.example` with:
   - Random database password (masked with `::add-mask::`)
   - `LLM_PROVIDER=mock` (placeholder analysis only)
   - `GITHUB_ENABLE_WRITES=false` (no real issue creation)
   - `SOURCE_DIR` set to workspace checkout
3. Run `bash scripts/run-scanners.sh . scan-output` (Trivy + Semgrep)
4. Start Docker Compose: `docker compose up -d --build`
5. Wait for service health (postgres, llm-service, orchestrator)
6. Run `bash scripts/upload-results.sh scan-output http://localhost:8080 ci-<timestamp>`
7. Teardown: `docker compose down -v` (runs with `if: always()`)
8. Print last 100 docker logs (runs with `if: always()`)
9. Upload scan results as artifacts (retention-days: 7)

**Artifact contents:**
- `trivy.sarif` – Trivy findings in SARIF format
- `semgrep.sarif` – Semgrep findings in SARIF format
- `upload-trivy.json`, `upload-semgrep.json` – Upload API responses
- `dedupe-result.json` – Dedupe endpoint response
- `analyze-result.json` – Analysis endpoint response
- `score-result.json` – Scoring endpoint response
- `issues-preview.json` – Issues dry-run preview

**Failure modes:**
- If any service health check times out (30 retries, 2 seconds each = ~60 seconds), the job fails
- If any API call returns non-2xx (via `curl --fail-with-body`), the job fails
- If a SARIF file is missing, empty, or invalid JSON, the job fails
- The job does **NOT** fail because findings exist (findings are expected)

**Step Summary (GitHub Actions):**
If `GITHUB_STEP_SUMMARY` is set, the script appends a markdown table with the top 5 scored findings:
- Rank, Priority, Score, File:Line, Identifier (CVE/CWE/finding)
- Table only; no raw descriptions, code, or sensitive data

## Local Scripts

### `scripts/run-scanners.sh [target_dir=.] [out_dir=scan-output]`

Runs Trivy and Semgrep as Docker containers with pinned images.

**Usage:**
```bash
# Default: scan current directory, output to scan-output/
bash scripts/run-scanners.sh

# Scan a specific directory
bash scripts/run-scanners.sh /path/to/repo

# Custom output directory
bash scripts/run-scanners.sh . my-scans/
```

**Features:**
- Respects `TRIVY_IMAGE` and `SEMGREP_IMAGE` environment variables (overrides defaults)
- Compatible with Git Bash on Windows (uses `pwd -W` and `MSYS_NO_PATHCONV=1`)
- Validates JSON output; fails if SARIF files are missing, empty, or malformed
- Prints file sizes for each output

**Trivy options:**
- Mode: `fs` (filesystem scan)
- Format: SARIF
- Severity: CRITICAL, HIGH, MEDIUM only
- Skip: .git, node_modules, .venv directories

**Semgrep options:**
- Config: `p/default` (Semgrep's default ruleset)
- Output: SARIF
- Flags: `--metrics=off`, `--disable-version-check`, `--quiet`

**Failure conditions:**
- Either scanner fails
- Output file missing or empty
- Output file is not valid JSON

### `scripts/upload-results.sh [out_dir=scan-output] [base_url=http://localhost:8080] [scan_id]`

Uploads SARIF files and runs the full VulnTriage pipeline.

**Usage:**
```bash
# Default: scan-output/, localhost:8080, auto-generated scan_id
bash scripts/upload-results.sh

# Custom output directory
bash scripts/upload-results.sh my-scans/

# Custom base URL (for remote orchestrator)
bash scripts/upload-results.sh scan-output http://your-server:8080

# Custom scan ID
bash scripts/upload-results.sh scan-output http://localhost:8080 my-scan-123
```

**Scan ID validation:**
- Must match `^[A-Za-z0-9_.-]{1,64}$` (alphanumeric, underscore, dot, dash)
- Default: `ci-<unix-timestamp>`

**Pipeline steps:**
1. Waits up to 120 seconds for orchestrator `/health` endpoint
2. Uploads Trivy SARIF as scan result
3. Uploads Semgrep SARIF as scan result (same scan ID)
4. Calls `/api/v1/scans/{id}/dedupe`
5. Calls `/api/v1/scans/{id}/analyze`
6. Calls `/api/v1/scans/{id}/score`
7. Calls `/api/v1/scans/{id}/issues?dry_run=true&preview=true` (dry-run preview)

**Output:**
- Each API response saved as JSON in `out_dir/`:
  - `upload-trivy.json`, `upload-semgrep.json`
  - `dedupe-result.json`
  - `analyze-result.json`
  - `score-result.json`
  - `issues-preview.json`
- If `GITHUB_STEP_SUMMARY` is set (GitHub Actions only):
  - Appends markdown table with top 5 scored findings
  - Format: Rank | Priority | Score | File:Line | Identifier
  - No descriptions, code, or sensitive data

**Failure conditions:**
- Health check times out
- Any API call returns non-2xx (uses `curl --fail-with-body`)
- SARIF files missing or not valid JSON

## Enabling Required Status Checks

After the first successful CI workflow run:

1. Go to repository **Settings** → **Rules** → **Rulesets** (or **Branches** → **Branch protection rules**)
2. Create or edit the rule for `main`:
   - **Require status checks to pass before merging**
   - Add these required checks:
     - `CI / go`
     - `CI / python`
     - `CI / docker-build`
     - `CI / repo-hygiene`
3. Optionally add the security scan as informational (not required):
   - `Security scan` (this will not block merges; it's advisory)
4. Save and enable the rule

The Security Scan workflow remains informational to avoid blocking merges due to findings; vulnerabilities are expected in security scans.

## Dependabot Configuration

`.github/dependabot.yml` enables automated dependency updates:

| Ecosystem | Directory | Frequency | Limit |
|-----------|-----------|-----------|-------|
| GitHub Actions | `/` | Weekly | 3 PRs |
| Go modules | `/orchestrator` | Weekly | 3 PRs |
| Python (pip) | `/llm-service` | Weekly | 3 PRs |
| Docker (Orchestrator) | `/orchestrator` | Weekly | 3 PRs |
| Docker (LLM Service) | `/llm-service` | Weekly | 3 PRs |

Dependabot will open pull requests for available updates (up to 3 at a time per ecosystem). These updates trigger CI automatically and can be reviewed before merging.

## Security & Compliance

### No Secrets Stored
- Database password is generated at runtime in the security scan workflow with `openssl rand -hex 16`
- It is immediately masked with `::add-mask::`
- Never logged or printed
- LLM provider is hardcoded to `mock` (no real LLM API key needed)
- `GITHUB_ENABLE_WRITES` is hardcoded to `false` (no real issue creation)
- No GitHub token anywhere

### Workflow Actions Pinned to Major Version Tags
- `actions/checkout@v4`
- `actions/setup-go@v5`
- `actions/setup-python@v5`
- `actions/upload-artifact@v4`

**Note:** These are pinned to major version tags, not commit SHAs. GitHub automatically updates patch versions within the major version. For maximum security, consider a future enhancement to pin exact commit SHAs in a custom workflow if needed.

### Top-Level `permissions: contents: read`
- All workflows declare `permissions: contents: read` at the top level
- No job-level permission escalation
- Prevents accidental write access

### Concurrency Groups
- Both workflows use concurrency groups based on PR number or branch name
- `cancel-in-progress: true` prevents redundant runs
- Pull request workflows cancel previous runs on the same PR

## Limitations

1. **Actions pinned to major tags only**
   - `actions/checkout@v4` will auto-update to future v4.x patch versions
   - If strict version control is needed, replace with explicit commit SHAs
   - Example: `actions/checkout@7dd9e2a3dc350cf687eb1b2a4fadfee8c33c5d7a`

2. **Mock LLM provider**
   - Security scan always uses `LLM_PROVIDER=mock`
   - All exploitability analyses and suggested fixes are placeholder text
   - Use for CI validation only; not suitable for real vulnerability assessment
   - To test with a real LLM: deploy orchestrator with `LLM_PROVIDER=real` and appropriate credentials

3. **Dry-run issues only**
   - GitHub issues workflow always runs with `dry_run=true&preview=true`
   - Zero network calls to GitHub
   - Use for testing; to create real issues, set `GITHUB_ENABLE_WRITES=true` manually in a separate deployment

4. **Public repository disclosure**
   - Artifacts and step summaries are visible to anyone with repository access
   - On public repositories, findings and code context are exposed
   - **Recommendation:** Use private repositories for security-sensitive scans, or disable artifact retention

5. **No automatic scan scheduling**
   - Weekly security scan is scheduled at Sundays 02:00 UTC
   - Adjust cron expression in `security-scan.yml` if a different schedule is preferred

## Verification Commands

**Lint shell scripts:**
```bash
bash -n scripts/run-scanners.sh scripts/upload-results.sh
```

**Verify no secrets or tokens in workflows:**
```bash
grep -n "pull_request_target\|workflow_run\|secrets\.\|GITHUB_TOKEN" .github/workflows/*.yml
# Should print nothing
```

**Check only allowed actions are used:**
```bash
grep -n "uses:" .github/workflows/*.yml
# Should only show: actions/checkout@v4, actions/setup-go@v5, 
#                   actions/setup-python@v5, actions/upload-artifact@v4
```

**Verify workflow structure (permissions, timeout, concurrency):**
```bash
grep -n "permissions\|timeout-minutes\|concurrency" .github/workflows/*.yml
# Should show permissions: contents: read in every workflow
# Should show timeout-minutes in every job
# Should show concurrency with cancel-in-progress for pull_request triggers
```

**Check secret pattern scan locally:**
```bash
git grep -nIE 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ|-----BEGIN KE[Y]' .github/workflows/
# Should print nothing (no matches)
```

## Running Locally

**Prerequisites:**
- Docker and Docker Compose installed
- Bash (or Git Bash on Windows)
- curl and jq
- PostgreSQL client (psql) optional for debugging

**Complete local scan:**
```bash
# 1. Create .env from example
cp .env.example .env

# 2. Set SOURCE_DIR to the repository you want to scan
export SOURCE_DIR="$(pwd)"
echo "SOURCE_DIR=$SOURCE_DIR" >> .env

# 3. Run scanners (outputs to scan-output/)
bash scripts/run-scanners.sh . scan-output

# 4. Start services
cd deploy && docker compose up -d --build && cd ..

# 5. Wait a few seconds, then upload and run pipeline
sleep 5
bash scripts/upload-results.sh scan-output http://localhost:8080 my-local-scan

# 6. View results
cat scan-output/score-result.json | jq .
cat scan-output/issues-preview.json | jq .

# 7. Cleanup
cd deploy && docker compose down -v && cd ..
```

## Testing Against Real GitHub

To test issue creation against a real (sandbox) repository:

1. **Create a private test repository:**
   ```bash
   gh repo create vulntriage-test --private
   ```

2. **Create a fine-grained GitHub token:**
   - GitHub Settings → Developer settings → Personal access tokens → Fine-grained tokens
   - Scope: Select only `vulntriage-test` repository
   - Permissions: Issues (Read and Write)
   - Copy the token (starts with `github_pat_`)

3. **Deploy orchestrator with real settings:**
   ```bash
   export GITHUB_REPO="username/vulntriage-test"
   export GITHUB_TOKEN="github_pat_..."
   export GITHUB_ENABLE_WRITES=true
   export LLM_PROVIDER=mock
   export SOURCE_DIR="$(pwd)"
   
   cd deploy && docker compose up -d --build orchestrator && cd ..
   
   # Upload and create real issues
   bash scripts/upload-results.sh scan-output http://localhost:8080 real-test-123
   
   # Check GitHub UI
   # https://github.com/username/vulntriage-test/issues
   ```

4. **Run the CI workflow:**
   - Push to your branch; CI runs automatically
   - Security scan stays in dry-run mode (no real issues created)
   - To enable real issues in CI, set `GITHUB_ENABLE_WRITES=true` as a repository secret
   - **Note:** This is not done by default to prevent accidental disclosure on public repositories
