---
agent: agent
description: Phase 7b-1 – capture reviewer feedback (GitHub label sync + manual API) and stop re-creating issues for false positives
---
Implement Phase 7b-1 of VulnTriage ONLY, following .github/copilot-instructions.md and the repo layout in it.

TOKEN BUDGET (strict):
- Never open files under testdata/sarif/ in full. Never re-read a file you just wrote.
- For test runs show only "--- FAIL" lines, per-package ok/FAIL lines and failure details. Show the full output only if something fails.
- Do NOT run docker or docker compose. The user runs them. Keep each one-line file summary to one line.

BEFORE ANYTHING ELSE:
- Run `git branch --show-current`. If it is not `phase-7b1-feedback-capture`, STOP and tell me.
- Run `go version`. Report it.
- Read: docs/phases/phase-05b-github-issues.md; orchestrator/internal/issues/ (fingerprint.go, service.go); orchestrator/internal/github/ (client.go, types.go); orchestrator/internal/api/handlers.go and fake_store.go; orchestrator/internal/store/store.go (interface and issue-link methods only); orchestrator/cmd/orchestrator/main.go; deploy/docker-compose.yml; .env.example.
- Summarize in at most 10 lines. In particular report: (a) the exact name, signature and package of the fingerprint function and whether the feedback code can import it without an import cycle; (b) whether the GitHub client's ListIssues result includes each issue's title, body, state and label names; (c) how handlers are routed and how the write deadline is extended for long handlers; (d) how the issues service reads existing links.
- If the fingerprint function cannot be reused without a cycle, move ONLY that pure function into a new package internal/fingerprint with NO behaviour change and update the imports. Tell me in the plan.
- If the existing code contradicts this prompt, tell me instead of guessing.

GOAL: record whether a human judged a finding a FALSE POSITIVE or CONFIRMED, keyed by the stable issue fingerprint from Phase 5b, and use it in exactly one way in this phase: the issue service must not create or update a GitHub issue for a fingerprint marked false positive. Scores, analyses and the dashboard views are NOT changed by feedback. Standard library only. No new Go dependency. Do NOT modify llm-service/ or anything under .github/.

HARD SAFETY RULES (non-negotiable):
1. You never call the real GitHub API. Tests use httptest servers only. Never print environment variable values.
2. The sync is READ-ONLY toward GitHub: it may only call ListIssues. It never creates, updates, labels or closes anything, and it needs neither GITHUB_ENABLE_WRITES nor a public-repo check.
3. The token appears only in the Authorization header: never in logs, errors, responses or tests' output.
4. Feedback never hides a finding from scoring, analysis or the dashboard. It only suppresses issue creation and updates.
5. If both the false-positive label and the confirmed label are present on an issue, treat the verdict as CONFIRMED (never suppress on an ambiguous signal).
6. A sync that did not see the complete issue list (page limit reached, an API error, a rate limit) must NOT delete anything. Deletions of stale GitHub-sourced feedback only happen after a complete, error-free read.
7. All free text (manual notes) is redacted with contextbuilder.Redact, stripped of control characters and newlines, and cut to 300 characters before storing. Request bodies are capped at 8 KiB, decoded with unknown fields rejected.

SCOPE (files only under orchestrator/, deploy/, docs/ and the root files named below):
1. orchestrator/migrations/006_finding_feedback.sql – table finding_feedback: repo TEXT NOT NULL DEFAULT '', fingerprint TEXT NOT NULL, verdict TEXT NOT NULL CHECK (verdict IN ('false_positive','confirmed')), source TEXT NOT NULL CHECK (source IN ('github_label','manual')), issue_number INTEGER, cve TEXT, cwe TEXT, file_hint TEXT, priority_hint TEXT, note TEXT, created_at and updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (repo, fingerprint). This is the ONLY schema change allowed.
2. orchestrator/internal/feedback/ (types.go, parse.go, service.go), depending only on small interfaces defined in the package:
   - parse.go: ParseMarker(body) returns the fingerprint from the FIRST match of the strict regex <!-- vulntriage:fp=([0-9a-f]{16}) --> or false. ParseTitle(title) extracts, using the strict regex ^\[VulnTriage\]\[(critical|high|medium|low) (\d{1,3})\] (CVE-\d{4}-\d{4,}|CWE-\d+|finding) in (.+)$, the priority hint, the CVE or CWE, and the file hint (only [A-Za-z0-9._/-] characters, at most 60). A title that does not match gives empty hints, not an error.
   - service.go: Record (manual), Delete (manual rows only), List, and Sync. Sync(ctx): list issues with the label "vulntriage" (state all, per_page 100, at most FEEDBACK_SYNC_MAX_PAGES pages, default 5); for each issue take the fingerprint from the body marker (issues without a parseable marker are counted as skipped_unparseable), decide the verdict from the label names (case-insensitive exact match against FEEDBACK_FP_LABEL default "false-positive" and FEEDBACK_CONFIRMED_LABEL default "confirmed"; issues with neither label are ignored; both labels means confirmed and counts as a conflict); upsert github_label rows with the hints; then, ONLY if the read was complete and error-free, delete github_label rows of this repo whose fingerprint was not labelled in this run. Manual rows are never touched by sync. A GitHub-sourced row never overwrites a manual row for the same fingerprint (manual wins). Summary: issues_scanned, false_positive, confirmed, added, updated, removed, conflicts, skipped_unparseable, complete (bool).
3. Manual recording: Record(ctx, scanID, findingID, verdict, note) loads the scan's canonical findings, requires the finding to be canonical in that scan, computes its fingerprint with the existing function, snapshots its CVE, CWE and a sanitized file hint, and stores source "manual" with the configured repo (GITHUB_REPO, or empty string when unset).
4. Store: extend the Store interface, the Postgres implementation and the in-memory fake with UpsertFeedback (respecting "manual wins"), GetFeedback(repo, fingerprint), ListFeedback(repo, limit), DeleteManualFeedback(repo, fingerprint), DeleteGithubFeedbackNotIn(repo, fingerprints).
5. Issue service: add a small optional interface (FeedbackLookup: returns the verdict for a repo and fingerprint). When the verdict is false_positive, the finding gets the new action skipped_false_positive with ZERO client write calls and no link is created or changed; confirmed or none proceeds as today. If the lookup is nil or fails, behave exactly as today (fail open for existing behaviour but log one safe line). Add skipped_false_positive to the summary counts.
6. API handlers in the existing router style:
   - POST /api/v1/feedback  body {scan_id, finding_id, verdict, note}: 400 for a bad verdict, a note over 300 characters, an unknown field or an oversized body; 404 for an unknown scan or finding; 409 if the finding is not canonical in that scan. Returns the stored record.
   - GET /api/v1/feedback?limit=  (default 100, max 500): the records, newest first.
   - DELETE /api/v1/feedback/{fingerprint}: removes a MANUAL record only (404 if none, 409 if the record is managed by a GitHub label).
   - POST /api/v1/feedback/sync: 503 if GITHUB_REPO or GITHUB_TOKEN is missing, else the Sync summary. Extend the write deadline for this handler with the existing helper.
7. orchestrator/cmd/orchestrator/main.go – wiring only; env FEEDBACK_FP_LABEL, FEEDBACK_CONFIRMED_LABEL, FEEDBACK_SYNC_MAX_PAGES (invalid values fall back to defaults with one safe log line). deploy/docker-compose.yml: pass these variables to the orchestrator with the defaults; do not change other services. .env.example: add them with comments and the defaults.
8. Tests (standard library, table-driven, httptest, fakes, no real database, no real network):
   - parse: marker accepted only when exactly 16 lowercase hex characters, a forged second marker is ignored, a missing marker returns false; titles that match, titles that do not, a hostile title (very long, control characters) gives empty hints.
   - sync: adds, updates and removes rows; label matching is case-insensitive; both labels means confirmed and a conflict; ignores issues without either label; skipped_unparseable counted; a manual row is not overwritten and not deleted; a PARTIAL read (page limit reached, API error, rate limit) deletes NOTHING and reports complete=false; the fake client records that ONLY list calls were made (zero create, update or close calls); the token never appears in any error string or captured log.
   - manual: bad verdict, over-long note, non-canonical finding, unknown scan or finding; a runtime-built secret-looking string in the note is redacted in the stored value; control characters and newlines removed; the repo scoping; the fingerprint stored equals the fingerprint the issues service computes for the same finding.
   - issue service: false_positive means skipped_false_positive with zero write calls on the fake client, in BOTH create and update situations; confirmed proceeds; removing the feedback makes the next run create the issue; nil lookup behaves as before.
   - handlers: every status code listed in item 6, DELETE of a GitHub-managed row gives 409, sync with the repo or token missing gives 503.
   - Build every secret-looking string at runtime from pieces. No secret-shaped literal in any committed file.
9. docs/phases/phase-07b1-feedback-capture.md – what was built, the label workflow (how to mark an issue as a false positive or confirmed, then run the sync), the API, the safety rules, and an honest LIMITATIONS section: anyone with triage access to the repository can label issues and therefore influence feedback; feedback only suppresses issue creation in this phase; GitHub-sourced feedback has no explanation text; the dashboard does not show feedback yet; an issue whose body marker was edited away cannot be matched; LLM prompt examples come in Phase 7b-2.

OUT OF SCOPE: sending feedback to the LLM or changing llm-service/, scoring changes, dashboard changes, closing or editing issues on GitHub, authentication for the API, any new Go dependency, anything under .github/.

RULES:
- First give me a short plan listing files in order and WAIT for my "go".
- Create ONE file at a time with a one-line summary after each.
- From orchestrator/ run `gofmt -l .` (must print nothing), `go vet ./...` and `go test ./... -count=1` (output limited as in TOKEN BUDGET).
- NEVER create binaries: no plain `go build`. If needed: `go build -o /dev/null ./cmd/orchestrator` (PowerShell: `-o NUL`).
- Do NOT run `docker compose down -v` or touch my database volume. Migration 006 will NOT apply to an existing volume; give me the exact reset commands at the end.
- Do NOT run state-changing git commands (add, commit, push, branch, merge, reset).
- Do NOT weaken a test to make it pass. If something fails, report the real reason.

WHEN DONE, give me exactly this and then STOP:
A. Live verification commands (Git Bash) for ME to run, with the expected output of each step: reset the volume and start the stack; run the sandbox issue flow so issues exist (writes on, as in Phase 5b); add the false-positive label to ONE issue in the GitHub UI; POST /api/v1/feedback/sync and show it recorded one false positive; GET /api/v1/feedback; rerun the issue creation and show skipped_false_positive for that finding and unchanged for the other; remove the label, run the sync again and show the record removed and the issue handled again; a manual feedback POST with a note and a DELETE of it; the 400, 404 and 409 cases.
B. A SELF-AUDIT table, one row per scope item 1 to 9, with PASS, FAIL or NOT DONE and EVIDENCE (a file path, or a test name copied from the test output). Count the rows correctly. No PASS without evidence.
C. `git status --short` output, confirming nothing under .github/ or llm-service/ changed, no binary, no go.mod or go.sum change, no .env.
D. ONE COMMIT MESSAGE PER FILE: every created or modified file with its own conventional-commit message in a sensible order (dependencies first), then a copy-pasteable bash block with one line per file: git add <path> && git commit -m "<message>".
E. The branch name (phase-7b1-feedback-capture), a PR title and a PR description.
Then say "Phase 7b-1 complete – awaiting review".