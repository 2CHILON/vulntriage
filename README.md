# VulnTriage

> Scanners find thousands of issues. VulnTriage tells you which ones actually matter.

[![CI](https://github.com/2CHILON/vulntriage/actions/workflows/ci.yml/badge.svg)](https://github.com/2CHILON/vulntriage/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)


![VulnTriage dashboard](docs/img/dashboard-overview.png)
![VulnTriage dashboard](docs/img/dashboard2.png)


VulnTriage takes the output of security scanners, merges duplicate findings, asks an LLM whether each one is really exploitable in the context of your code, ranks everything with a transparent risk score, and opens prioritized GitHub issues. Reviewers can mark findings as false positives, and VulnTriage remembers.

It is built to be safe by default: dry runs, private repositories only, secret redaction, strict validation of everything the model returns, and no real LLM key required to try it.

## Why

A single repository can produce hundreds of scanner findings. Many are duplicates, unreachable or low risk, so developers stop reading them and real vulnerabilities slip through. VulnTriage sits between the scanners and the people who fix things, and answers one question: what should I fix first, and why?

## How it works

| Step | What happens |
|------|--------------|
| 1. Scan | Trivy (dependencies) and Semgrep (source code) produce SARIF files. |
| 2. Normalize | Every result becomes one unified finding with a stable ID. |
| 3. Deduplicate | Findings that describe the same problem, even from different scanners, are grouped. One canonical finding represents each group. |
| 4. Enrich | For code findings, the lines around the flagged line are read. For dependency findings, VulnTriage checks whether the package is directly imported. Secrets are redacted before anything leaves the process. |
| 5. Analyze | A separate LLM service returns a validated verdict: exploitable or not, confidence, reasoning and a suggested fix. |
| 6. Score | A deterministic 0-100 score combines severity, the verdict, reachability and exposure. The breakdown is stored with the score. |
| 7. Report | The highest-scoring findings become GitHub issues. Reruns update existing issues and never create duplicates. |
| 8. Learn | Reviewers mark findings as false positive or confirmed. False positives stop producing issues, and past verdicts are shown to the LLM as hints. |

## Architecture

```mermaid
flowchart LR
    DEV([Push or pull request]) --> GHA[GitHub Actions]
    GHA --> TRIVY["Trivy<br/>dependencies"]
    GHA --> SEMGREP["Semgrep<br/>source code"]
    TRIVY -- SARIF --> ORCH
    SEMGREP -- SARIF --> ORCH

    subgraph core [VulnTriage]
        ORCH["Orchestrator (Go)<br/>normalize, dedupe, context,<br/>score, issues, feedback"]
        DB[("PostgreSQL")]
        LLM["LLM service (Python)<br/>validated verdicts"]
    end

    ORCH <--> DB
    ORCH -- "finding + redacted context<br/>+ reviewer hints" --> LLM
    LLM -- "exploitable, confidence,<br/>reasoning, fix" --> ORCH
    DB -.-> GRAF["Grafana dashboard<br/>(optional, read-only role)"]
    ORCH -- "ranked issues<br/>(dry run by default)" --> ISSUES[GitHub Issues]
    ISSUES -- "false-positive / confirmed labels" --> ORCH
```

| Component | Technology | Responsibility |
|-----------|------------|----------------|
| Orchestrator | Go, standard library plus pgx | HTTP API, SARIF parsing, deduplication, context building and redaction, scoring, GitHub issues, feedback |
| LLM service | Python, FastAPI, Pydantic | Builds the prompt, calls the provider, validates the JSON verdict. Only a mock provider is implemented. |
| Database | PostgreSQL 16 | Findings, analyses, scores, issue links, feedback |
| Dashboard | Grafana, optional | Trends, alert reduction, priorities, top risks. Reads through a read-only database role. |
| CI | GitHub Actions | Tests, repository hygiene checks, and a workflow that runs VulnTriage on the repository itself |

Design decisions:

- **Two services, one strict contract.** The Go orchestrator never trusts the Python service, and the Python service never trusts the model. Both sides validate every response.
- **Everything the model or a reviewer writes is untrusted input.** Scanned code, reviewer notes and model output are redacted, length-limited and placed inside delimited or fenced blocks.
- **Safe defaults.** Dry run unless two separate settings say otherwise, private repositories only, caps on how many issues one run can open.
- **Explainable and repeatable.** Scoring is a pure function with a stored breakdown. Issue fingerprints are stable across scans, so reruns update instead of duplicate.

## Quick start

You need Docker (with Compose), Git, Bash (Git Bash on Windows) and Python 3. No API keys are needed: the LLM service runs a deterministic mock provider.

```bash
git clone https://github.com/2CHILON/vulntriage.git
cd vulntriage
cp .env.example .env
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build

# Use the bundled Trivy and Semgrep results for OWASP Juice Shop
mkdir -p scan-output
cp testdata/sarif/trivy.sarif testdata/sarif/semgrep.sarif scan-output/

# Upload both into one scan, then dedupe, analyze, score and preview the issues
bash scripts/upload-results.sh scan-output http://localhost:8080 my-first-scan
```

Look at the ranked findings:

```bash
curl -s http://localhost:8080/api/v1/scans/my-first-scan/scores | python -m json.tool | head -60
```

Preview the GitHub issues without posting anything:

```bash
curl -s -X POST "http://localhost:8080/api/v1/scans/my-first-scan/issues?preview=true"
```

On Windows, run the scripts from Git Bash with Docker Desktop in Linux-container mode.

## Using it on your own project

```bash
# 1. Run Trivy and Semgrep (Docker images, pinned versions) and write SARIF to scan-output/
bash scripts/run-scanners.sh /path/to/project scan-output

# 2. Let the context builder read your code (mounted read-only into the orchestrator)
export SOURCE_DIR=/path/to/project
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build

# 3. Run the pipeline
bash scripts/upload-results.sh scan-output http://localhost:8080 my-project-1
```

If `SOURCE_DIR` is not set, the sample repository in `testdata/sample-repo` is mounted and findings in your own code are analyzed without code context.

### Opening real GitHub issues

1. Use a **private** repository. VulnTriage refuses to post vulnerability details to a public one.
2. Create the labels `vulntriage`, `security` and `priority:critical`, `priority:high`, `priority:medium`, `priority:low` in that repository.
3. Create a fine-grained token limited to that repository with **Issues: Read and write**.
4. Set `GITHUB_REPO`, `GITHUB_TOKEN` and `GITHUB_ENABLE_WRITES=true` in `.env`, then restart the orchestrator.
5. Call the endpoint with `dry_run=false`:

```bash
curl -X POST "http://localhost:8080/api/v1/scans/my-first-scan/issues?dry_run=false"
```

Running it again leaves matching issues unchanged. If a finding's score or content changes, its issue is updated. Issues you closed stay closed unless `GITHUB_REOPEN_CLOSED=true`.

### Reviewer feedback

Mark a finding as a false positive or confirmed in either of two ways:

- **On GitHub:** add the label `false-positive` (or `confirmed`) to the issue, then call `POST /api/v1/feedback/sync`.
- **Through the API:**

```bash
curl -X POST http://localhost:8080/api/v1/feedback \
  -H "Content-Type: application/json" \
  -d '{"scan_id":"my-first-scan","finding_id":"<id from /scores>","verdict":"false_positive","note":"input is validated upstream"}'
```

Effects:

- A finding marked as a false positive no longer produces or updates an issue (action `skipped_false_positive`).
- When a later finding has the same CVE or CWE, up to three past verdicts are sent to the LLM as untrusted hints.
- Scores, analyses and the dashboard are not changed by feedback.

### Dashboard

```bash
# add GRAFANA_ADMIN_PASSWORD and GRAFANA_DB_PASSWORD to .env first
docker compose --env-file .env -f deploy/docker-compose.yml --profile dashboard up -d
```

Open http://localhost:3000 and sign in as `admin` with `GRAFANA_ADMIN_PASSWORD`. The dashboard is provisioned from files in `dashboard/grafana/`. Grafana is bound to localhost and queries a read-only database role that can only read a small set of `dash_*` views, which contain no free text.

## API

The orchestrator listens on port 8080. All request and response bodies are JSON.

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | Liveness check |
| POST | `/api/v1/scans` | Upload SARIF into a scan. Body: `{"scan_id", "tool_name", "sarif_data"}`. Uploading to an existing `scan_id` adds to it. |
| POST | `/api/v1/scans/{id}/dedupe` | Recompute duplicate groups for the whole scan |
| POST | `/api/v1/scans/{id}/analyze` | Send canonical findings to the LLM service. Add `?force=true` to redo existing analyses. |
| GET | `/api/v1/scans/{id}/analyses` | List analyses for a scan |
| GET | `/api/v1/scans/{id}/findings/{findingID}/analysis` | One analysis |
| GET | `/api/v1/scans/{id}/findings/{findingID}/context` | The redacted context that would be sent to the LLM |
| POST | `/api/v1/scans/{id}/score` | Compute scores for the scan |
| GET | `/api/v1/scans/{id}/scores` | Ranked findings with score breakdowns |
| POST | `/api/v1/scans/{id}/issues` | Create or update GitHub issues. Query: `dry_run` (default `true`), `preview` (default `false`). |
| POST | `/api/v1/feedback` | Record a verdict. Body: `{"scan_id", "finding_id", "verdict", "note"}` |
| GET | `/api/v1/feedback` | List recorded verdicts |
| DELETE | `/api/v1/feedback/{fingerprint}` | Remove a manually recorded verdict |
| POST | `/api/v1/feedback/sync` | Read the false-positive and confirmed labels from GitHub (read-only) |

The API has no authentication. It is meant to run locally or on a private network.

## How scoring works

Each finding gets four components between 0 and 1, combined with configurable weights:

| Component | Default weight | Value |
|-----------|----------------|-------|
| Severity | 0.35 | critical 1.00, high 0.75, medium 0.50, low 0.25, other 0.10. A stand-in for CVSS. |
| LLM verdict | 0.35 | Exploitable: 0.5 + 0.5 x confidence. Not exploitable: 0.5 - 0.5 x confidence. No usable verdict: 0.5, noted as unavailable. |
| Reachability | 0.20 | Code finding 1.0. Dependency finding: directly imported 1.0, not imported 0.3, unknown 0.5. |
| Exposure | 0.10 | 1.0 for paths in `EXPOSURE_CRITICAL_PATHS`, 0.2 for test, docs and example paths, otherwise 0.5. |

Score = round(100 x weighted sum). Priority: 80 or more is critical, 60 or more is high, 40 or more is medium, otherwise low. The weights are normalized to sum to 1, and invalid values fall back to the defaults. Every stored score carries its full breakdown, so you can see why a finding ranks where it does.

## Safety model

- **Dry run by default.** Posting issues needs `GITHUB_ENABLE_WRITES=true` **and** `dry_run=false`. A real request while writes are off returns 403 instead of silently doing a dry run.
- **Private repositories only.** Public repositories are refused, because issues describe vulnerabilities.
- **Limits.** Minimum score, a cap on issues per run, and a delay between writes.
- **Tokens.** The GitHub token is used only in the Authorization header and never appears in logs, errors or responses.
- **Secret redaction before the LLM.** Private key blocks, cloud keys, tokens, JWTs, credentials in URLs and key/value secrets are replaced, on the whole file before the code window is cut.
- **Context builder.** Path traversal and symlink escapes are rejected, files like `.env` and `*.pem` are never read, and snippets are never stored in the database.
- **Untrusted text everywhere.** Scanned code, model output and reviewer notes are redacted, length-limited, and placed in delimited or fenced blocks. Issue bodies contain no source code.
- **Strict model output.** The LLM service validates a JSON schema, retries once, and reports `analysis_failed` instead of crashing.
- **Read-only dashboard role.** `SELECT` on a few views only, one connection limit, read-only transactions and a statement timeout.
- **Ambiguous feedback never suppresses.** An issue with both labels counts as confirmed, and an incomplete read of the issue list deletes nothing.
- **Hardened CI.** Read-only workflow permissions, only first-party actions, no secrets, `pull_request` triggers only, and a hygiene script that fails on committed secrets.

## Configuration

Copy `.env.example` to `.env`. All values below are optional.

| Variable | Default | Meaning |
|----------|---------|---------|
| `SOURCE_DIR` | `testdata/sample-repo` | Host folder mounted read-only for context building (`SOURCE_ROOT` inside the container) |
| `CONTEXT_LINES` | `20` | Lines of code before and after a flagged line |
| `LLM_PROVIDER` | `mock` | LLM provider used by the Python service |
| `LLM_API_KEY`, `LLM_MODEL` | empty | For a future real provider |
| `LLM_SERVICE_URL` | `http://llm-service:8000` | Where the orchestrator finds the LLM service |
| `LLM_CLIENT_TIMEOUT_SECONDS` | `30` | Per-request timeout |
| `ANALYSIS_MIN_SEVERITY` | `medium` | Findings below this are not sent to the LLM |
| `ANALYSIS_MAX_FINDINGS` | `100` | Cap per analyze run |
| `ANALYSIS_CONCURRENCY` | `4` | Parallel analyses |
| `ANALYSIS_TIMEOUT_SECONDS` | `300` | Overall deadline for one analyze run |
| `SCORE_WEIGHT_SEVERITY`, `SCORE_WEIGHT_LLM`, `SCORE_WEIGHT_REACHABILITY`, `SCORE_WEIGHT_EXPOSURE` | `0.35`, `0.35`, `0.20`, `0.10` | Scoring weights |
| `EXPOSURE_CRITICAL_PATHS`, `EXPOSURE_LOW_PATHS` | empty, `test/,tests/,testdata/,spec/,docs/,examples/` | Path prefixes for the exposure component |
| `GITHUB_REPO` | empty | `owner/name` of the private repository for issues |
| `GITHUB_TOKEN` | empty | Fine-grained token with Issues read and write |
| `GITHUB_API_URL` | `https://api.github.com` | API base URL |
| `GITHUB_ENABLE_WRITES` | `false` | Must be `true` for real issue creation |
| `GITHUB_MIN_SCORE` | `60` | Minimum score for an issue |
| `GITHUB_MAX_ISSUES_PER_RUN` | `10` | Cap on creates and updates per run |
| `GITHUB_REOPEN_CLOSED` | `false` | Reopen issues a human closed |
| `GITHUB_LABELS` | `vulntriage,security` | Labels added to new issues |
| `GITHUB_CREATE_DELAY_MS`, `GITHUB_TIMEOUT_SECONDS` | `1000`, `15` | Delay between writes, request timeout |
| `FEEDBACK_FP_LABEL`, `FEEDBACK_CONFIRMED_LABEL` | `false-positive`, `confirmed` | Label names read by the feedback sync |
| `FEEDBACK_SYNC_MAX_PAGES` | `5` | Pages of issues read per sync |
| `GRAFANA_ADMIN_PASSWORD`, `GRAFANA_DB_PASSWORD` | empty | Only for the dashboard profile. Generate them locally and never commit them. |

The compose file is for local development. It uses default database credentials, so do not expose its ports on a shared network.

## CI/CD

| Workflow | Runs on | What it does |
|----------|---------|--------------|
| **CI** | Pull requests and pushes to `main` | Jobs `go` (gofmt, vet, tests), `python` (ruff, pytest), `docker-build` (images and compose file) and `repo-hygiene` (no tracked `.env` or binaries, only allowed actions, no secret-shaped strings) |
| **Security scan** | Pull requests, manual runs, weekly | Runs Trivy and Semgrep on the repository, feeds the results through VulnTriage inside the runner, and publishes a short summary and the SARIF files. The issue step is a dry-run preview, so nothing is posted. |

`main` is protected: changes go through pull requests, and the four CI jobs must pass. Dependabot proposes weekly updates for GitHub Actions, Go modules, Python packages and Docker images. The same hygiene checks run locally with `bash scripts/repo-hygiene.sh`.

## Repository layout

```
vulntriage/
├── orchestrator/            Go service
│   ├── cmd/orchestrator/    entry point and wiring
│   ├── internal/            analysis, api, contextbuilder, dedupe, feedback, github,
│   │                        issues, llmclient, model, parsers, scoring, store
│   └── migrations/          SQL schema
├── llm-service/             Python FastAPI service (mock provider, prompts, tests)
├── dashboard/grafana/       provisioning files, dashboard JSON, read-only role setup
├── deploy/                  docker-compose.yml
├── scripts/                 run-scanners.sh, upload-results.sh, repo-hygiene.sh
├── testdata/                SARIF fixtures and a sample repository
├── docs/                    per-phase design notes, provider swap guide
└── .github/                 workflows, Dependabot, agent instructions and phase prompts
```

## Development

```bash
# Go (from orchestrator/)
gofmt -l .          # must print nothing
go vet ./...
go test ./... -count=1

# Python (from llm-service/, inside a virtual environment)
pip install -r requirements-dev.txt
ruff check .
pytest -q

# Repository checks (from the repo root)
bash scripts/repo-hygiene.sh
```

The Go tests use in-memory fakes and local test servers, so they need no database or network. Per-phase design notes live in `docs/phases/`. To connect a real LLM provider, follow `docs/llm-provider-swap.md`; every place to change is marked `TODO(REAL-LLM)`.

## Results so far

Deduplication on the bundled OWASP Juice Shop results (Trivy and Semgrep uploaded into one scan):

| Input | Findings | Canonical after dedupe | Reduction |
|-------|----------|------------------------|-----------|
| Juice Shop (Trivy 54 + Semgrep 25) | 79 | 71 | 10.1% |

The LLM provider is a mock, so metrics that depend on model judgement, such as triage precision and false-positive rate, are not reported. A broader benchmark against intentionally vulnerable applications is planned once a real provider is connected.

## Status and roadmap

- [x] SARIF parsing for Trivy and Semgrep, stable finding IDs
- [x] Cross-scanner deduplication
- [x] Context builder with secret redaction and path safety
- [x] LLM service with schema validation and a mock provider
- [x] Transparent risk scoring with stored breakdowns
- [x] Idempotent GitHub issues with dry run and safety limits
- [x] CI, security scan workflow and Dependabot
- [x] Grafana dashboard with a read-only role
- [x] Reviewer feedback: GitHub label sync, manual API, issue suppression, LLM hints
- [ ] A real LLM provider
- [ ] OWASP ZAP and OWASP Dependency-Check scanners
- [ ] Benchmark with published numbers
- [ ] Numeric CVSS instead of a severity stand-in
- [ ] Closing issues when findings disappear
- [ ] API authentication
- [ ] Asynchronous analysis for large scans
- [ ] Kubernetes manifests

## Known limitations

- The LLM provider is a mock: verdicts are placeholders, labelled as such in every issue.
- Severity stands in for CVSS, and reachability means direct imports only. Transitive dependencies are not traced, so "not imported" does not prove a package is unused.
- Context is a fixed window of lines. Enclosing functions are not extracted.
- Only Trivy and Semgrep results are wired in.
- Issue fingerprints can drift if the canonical finding of a group changes or lines move enough to reorder findings.
- Issues are never closed automatically.
- Anyone with triage access to the repository can add feedback labels, and so influence which issues are suppressed.
- GitHub labels carry no explanation text. Only manually recorded feedback can include a note.
- The analyze and issue endpoints are synchronous, which limits scan size.
- The API has no authentication, and the compose file uses default local credentials.
- The dashboard reads the local database only. CI runners use throwaway databases.

## How this was built

VulnTriage was built phase by phase: parsing, deduplication, context building, analysis, scoring, issues, CI, dashboard and feedback. Each phase started from a written specification (kept in `.github/prompts/`), was implemented with AI coding assistants (GitHub Copilot with Claude models), and was then reviewed, tested and run against real services before merging. Several bugs that unit tests with fakes could not catch were found this way, including a JSONB decoding panic, a Docker build that compiled only one file, and an unreachable API.

## License

MIT. See [LICENSE](LICENSE).