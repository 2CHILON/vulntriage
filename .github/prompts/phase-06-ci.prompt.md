---
agent: agent
description: Phase 6 – GitHub Actions CI (tests, hygiene) and a scan workflow that runs VulnTriage in CI (dry run only)
---
Implement Phase 6 of VulnTriage ONLY, following .github/copilot-instructions.md and the repo layout in it.

TOKEN BUDGET (strict):
- Never open files under testdata/sarif/ in full. Never re-read a file you just wrote.
- Do NOT run docker, docker compose or any scanner yourself. The user runs the scripts. You may only run: `git branch --show-current`, `bash -n` on scripts, and read-only greps.
- Keep each one-line file summary to one line.

PINNED VERSIONS (given by the user, use exactly these):
- TRIVY_IMAGE = aquasec/trivy:0.76.2
- SEMGREP_IMAGE = semgrep/semgrep:1.185.0
If either still contains the characters "<" or ">", STOP and tell me.

BEFORE ANYTHING ELSE:
- Run `git branch --show-current`. If it is not `phase-6-ci`, STOP and tell me.
- Read: docs/phases/phase-05b-github-issues.md, deploy/docker-compose.yml, .env.example, .gitignore, the first 30 lines of orchestrator/Dockerfile and llm-service/Dockerfile, orchestrator/go.mod (the go directive only), llm-service/requirements-dev.txt, and ONLY the upload handler part of orchestrator/internal/api/handlers.go (request format of POST /api/v1/scans). List .github/ and scripts/ with ls (names only).
- Summarize in at most 8 lines. In particular report: the compose service names, ports and build contexts; every env variable compose needs to start (database credentials etc.); the healthchecks; the exact upload request JSON; which Go and Python versions the repo expects.
- If the existing code contradicts this prompt, tell me instead of guessing.

GOAL: (1) a CI workflow that tests and checks every pull request, so that required status checks can be enabled afterwards; (2) a workflow that runs Trivy and Semgrep on the repository, feeds the results through VulnTriage (upload, dedupe, analyze, score, issue PREVIEW) inside the runner, and publishes a short summary. Plus two scripts the user can also run locally. NO Go or Python source files may be modified. NO new dependencies.

You MAY create and edit files in .github/workflows/ and .github/dependabot.yml. You must NOT modify .github/copilot-instructions.md, .github/prompts/ or .github/instructions/.

HARD SECURITY RULES for every workflow (non-negotiable):
1. Top-level `permissions: contents: read` in every workflow and no job-level permission above that.
2. Triggers: ci.yml runs on pull_request and on push to main. security-scan.yml runs on pull_request, workflow_dispatch and a weekly schedule. NEVER use pull_request_target or workflow_run.
3. Only these actions, by major version tag: actions/checkout@v4 (always with persist-credentials: false), actions/setup-go@v5, actions/setup-python@v5, actions/upload-artifact@v4. No other marketplace or third-party action. Run Trivy and Semgrep as docker images pinned to the versions above, set in a workflow-level env block.
4. NO secrets of any kind: do not reference `secrets.` or GITHUB_TOKEN anywhere. The LLM provider is the mock, GITHUB_ENABLE_WRITES is false, and no token is passed to any container. The issues step is a DRY RUN preview only and posts nothing.
5. Never interpolate untrusted context values (github.head_ref, PR titles, branch names, github.event.*) into a `run:` block. If needed, pass them through `env:` and quote them. The scan ID is built only from github.run_id and github.run_attempt.
6. Every job has timeout-minutes. Every workflow has a concurrency group with cancel-in-progress: true for pull requests.
7. Shell steps use bash with `set -euo pipefail`. Teardown (docker compose down -v) and the print of `docker compose logs --tail 100` run with `if: always()` or on failure.
8. Artifacts: retention-days 7, containing only the SARIF files and the JSON summaries, never logs or env files.

SCOPE:
1. .github/workflows/ci.yml, workflow name "CI", with these job ids (the ids become the required-check names, keep them exactly): `go`, `python`, `docker-build`, `repo-hygiene`.
   - go: setup-go with go-version-file orchestrator/go.mod and caching; in orchestrator/: fail if `gofmt -l .` prints anything, then `go vet ./...`, then `go test ./... -count=1`.
   - python: setup-python 3.12 with pip caching; in llm-service/: pip install -r requirements-dev.txt, `ruff check .`, `pytest -q`.
   - docker-build: `docker build` both service images (use the build contexts you found in compose, no push) and validate compose with `docker compose -f deploy/docker-compose.yml config -q` using a `.env` created from .env.example.
   - repo-hygiene: fail if .env is tracked; fail if a compiled binary is tracked (orchestrator/orchestrator, *.exe, *.dll, *.so, *.dylib); fail if any `uses:` line in .github/workflows is not one of the four allowed actions; run `git grep -nIE` for secret-shaped strings with these patterns: AKIA[0-9A-Z]{16}, gh[pousr]_[A-Za-z0-9]{30,}, github_pat_[A-Za-z0-9_]{20,}, xox[baprs]-[A-Za-z0-9-]{10,}, AIza[0-9A-Za-z_-]{35}, sk_live_[A-Za-z0-9]{10,}, eyJ[A-Za-z0-9_-]{10,}\.eyJ, and a private-key header pattern. Write the private-key pattern so that the workflow file does NOT match itself (for example with a bracket expression such as KE[Y]). Prove it by running the same git grep locally over .github/workflows/ and showing it prints nothing.
2. .github/workflows/security-scan.yml, workflow name "Security scan", one job `scan`:
   - checkout, then a step that creates .env from .env.example with a runtime-generated database password if the compose file needs one (follow what you found; do not print it, mask it with ::add-mask::), set SOURCE_DIR to $GITHUB_WORKSPACE so the context builder reads the checkout, force LLM_PROVIDER=mock and GITHUB_ENABLE_WRITES=false.
   - bash scripts/run-scanners.sh, then `docker compose up -d --build`, then bash scripts/upload-results.sh. Teardown always. The job must FAIL if the pipeline itself fails (health timeout, any non-2xx from the orchestrator). It must NOT fail because findings exist.
   - upload the SARIF files and JSON summaries as one artifact.
3. scripts/run-scanners.sh [target_dir=.] [out_dir=scan-output]: runs Trivy (fs, vulnerabilities only, skip .git, node_modules and any .venv directories, SARIF output) and Semgrep (config p/default, --metrics=off, --disable-version-check, --quiet, --sarif, written with a shell redirect to the output file) as docker containers with the pinned images (overridable through TRIVY_IMAGE and SEMGREP_IMAGE env variables), source mounted read-only. It must work in Git Bash on Windows (set MSYS_NO_PATHCONV=1 for docker calls and use `pwd -W` when available) and on Linux. Fail if an output file is missing, empty or not valid JSON. Print file sizes.
4. scripts/upload-results.sh [out_dir=scan-output] [base_url=http://localhost:8080] [scan_id]: finds a python interpreter (python3, python or py), waits up to 120 seconds for GET /health, uploads trivy.sarif and semgrep.sarif into ONE scan using the exact request format of the upload handler, then calls dedupe, analyze, score and the issues endpoint as a dry-run preview. Writes each JSON response into out_dir. Uses `curl --fail-with-body`. Validates scan_id against ^[A-Za-z0-9_.-]{1,64}$ (default ci-<unix time>). Prints a short summary. If GITHUB_STEP_SUMMARY is set, appends a markdown table of the top 5 scored findings (rank, priority, score, file:line, CVE or CWE) and NOTHING else from the findings (no descriptions, no code). Never print environment variable values.
5. .github/dependabot.yml: weekly updates for github-actions (/), gomod (/orchestrator), pip (/llm-service) and docker (/orchestrator and /llm-service), with open-pull-requests-limit 3 each.
6. .gitignore: add scan-output/ if missing.
7. docs/phases/phase-06-ci.md: what each workflow does, the job ids, how to run the scripts locally, how to enable required status checks AFTER the first successful run (the required checks are CI / go, CI / python, CI / docker-build and CI / repo-hygiene; the security scan stays informational), and an honest LIMITATIONS section: actions are pinned to major tags, not commit SHAs; the AI provider is a mock, so verdicts are placeholders; on public repositories the artifacts and the step summary expose the findings; issue creation from CI is deliberately not enabled.

OUT OF SCOPE: real GitHub issue creation from CI, code-scanning SARIF upload, any change to Go or Python source, tests, migrations, the compose file (if it must change, tell me instead), anything in llm-service/ or orchestrator/.

RULES:
- First give me a short plan listing files in order and WAIT for my "go".
- Create ONE file at a time with a one-line summary after each.
- Do NOT run state-changing git commands (add, commit, push, branch, merge, reset).
- Do NOT weaken a check to make it pass. Do NOT use `|| true` to hide a failing step.

WHEN DONE, give me exactly this and then STOP:
A. The outputs of these read-only checks, shown in full: `bash -n scripts/run-scanners.sh scripts/upload-results.sh`; `grep -n "pull_request_target\|workflow_run\|secrets\.\|GITHUB_TOKEN" .github/workflows/*.yml` (must print nothing); `grep -n "uses:" .github/workflows/*.yml` (only the four allowed actions); `grep -n "permissions\|timeout-minutes\|concurrency" .github/workflows/*.yml`; the local self-match check of the secret patterns over .github/workflows/.
B. A SELF-AUDIT table, one row per scope item 1 to 7 with PASS, FAIL or NOT DONE and EVIDENCE (file path plus the exact grep line). Count the rows correctly. No PASS without evidence.
C. `git status --short` output, confirming no Go or Python source, no go.mod, no compose file and nothing under .github/ other than workflows/ and dependabot.yml changed.
D. ONE COMMIT MESSAGE PER FILE: every created or modified file with its own conventional-commit message in a sensible order, then a copy-pasteable bash block with one line per file: git add <path> && git commit -m "<message>".
E. The branch name (phase-6-ci), a PR title and a PR description.
Then say "Phase 6 complete – awaiting review".