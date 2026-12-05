# Phase 7b-1: Feedback Capture and False-Positive Suppression

## Overview

Phase 7b-1 implements a feedback system to record whether a human reviewer has judged a finding as a **false positive** or **confirmed**, and uses that feedback to suppress GitHub issue creation and updates for false positives.

Feedback is captured in two ways:
1. **GitHub Label Sync**: Automatic sync from issue labels (read-only, no writes to GitHub)
2. **Manual API**: Direct recording via `/api/v1/feedback` endpoints

Feedback is keyed by a stable **fingerprint** (computed in Phase 5b for each canonical finding) and stored in the `finding_feedback` table.

## Architecture

### Database Schema

New table `finding_feedback` stores:
- `repo` (string, default empty): GitHub repository in `owner/repo` format
- `fingerprint` (string): 16-character lowercase hex, stable across scans
- `verdict` (string): `'false_positive'` or `'confirmed'` (checked constraint)
- `source` (string): `'github_label'` or `'manual'` (checked constraint)
- `issue_number` (int, nullable): GitHub issue number (for github_label source)
- `cve`, `cwe`, `file_hint`, `priority_hint` (strings): Snapshot from the finding
- `note` (string, nullable): Manual notes (redacted, max 300 chars)
- `created_at`, `updated_at` (TIMESTAMPTZ): Automatic timestamps

**Primary Key**: `(repo, fingerprint)`

**Migration**: `006_finding_feedback.sql`

### Feedback Service

**Location**: `orchestrator/internal/feedback/`

**Core Files**:
- `types.go`: Constants and data structures
- `parse.go`: Extract fingerprint from issue body marker and title hints
- `service.go`: Business logic (Record, Delete, List, Sync)

**Key Functions**:

- **ParseMarker(body)**: Extract 16-character hex fingerprint from HTML comment `<!-- vulntriage:fp=XXXXXXXXXXXXX -->`. Ignores forged second markers. Returns empty string if no valid marker found.

- **ParseTitle(title)**: Extract hints from GitHub issue title format:
  ```
  [VulnTriage][<priority> <score>] <identifier> in <file>
  ```
  Priority: `critical|high|medium|low`
  Identifier: `CVE-yyyy-nnnn`, `CWE-nnn`, or `finding`
  File: 1-60 characters of `[A-Za-z0-9._/-]`
  Returns empty hints (not an error) for non-matching titles.

- **Service.Sync(ctx)**: Read issues from GitHub with label "vulntriage":
  - Fetch up to `FEEDBACK_SYNC_MAX_PAGES` pages (default 5) of 100 issues each
  - Skip pull requests (have `pull_request` key in GitHub JSON)
  - Extract fingerprint from body marker (count unparseable)
  - Determine verdict from labels:
    - Both `false-positive` and `confirmed` labels → conflict (resolved to confirmed)
    - Only `false-positive` → false_positive
    - Only `confirmed` → confirmed
    - Neither → ignored (no upsert)
  - **Never overwrite manual records with github_label records**
  - Upsert rows with github_label source and title hints
  - **Only if read was complete and error-free**: delete github_label rows whose fingerprint was not seen in this run
  - Return `SyncResult` with counts

- **Service.Record(ctx, fp, verdict, note, cve, cwe, fileHint, priorityHint)**: Manual recording
  - Validate verdict (must be `false_positive` or `confirmed`)
  - Redact and sanitize note (remove control chars, newlines, secret patterns, truncate to 300 chars)
  - Snapshot CVE, CWE, file hint, priority hint from the finding
  - Upsert row with source=`manual`
  - Use configured repo (from `GITHUB_REPO` env, default empty string)

- **Service.Delete(ctx, fingerprint)**: Delete manual records only
  - Verify record exists and is manual source
  - Delete or return 409 error if github_label source

- **Service.List(ctx, limit)**: Retrieve feedback records for the repo, newest first

### Store Extension

**Store Interface** (`orchestrator/internal/dedupe/store_iface.go`):
- `UpsertFeedback(ctx, record)`: Insert or update (manual wins)
- `GetFeedback(ctx, repo, fingerprint)`: Single record
- `ListFeedback(ctx, repo, limit)`: Multiple records, newest first
- `DeleteManualFeedback(ctx, repo, fingerprint)`: Manual only
- `DeleteGithubFeedbackNotIn(ctx, repo, fingerprints)`: Cleanup after sync

**Implementation**: `orchestrator/internal/store/store.go` (Postgres)

**Fake Store**: `orchestrator/internal/api/fake_store.go` (in-memory for tests)

### Issue Service Integration

**Location**: `orchestrator/internal/issues/service.go`

**New Field**: Optional `FeedbackLookup` interface (can return verdict for repo+fingerprint)

**Logic in CreateIssue and UpdateIssue**:
1. If feedback lookup is configured, query the verdict for the finding's fingerprint
2. If verdict is `false_positive`: set action to `skipped_false_positive`, **do NOT create or update any GitHub issue** (zero writes to GitHub client)
3. If verdict is `confirmed` or lookup returns nil/error: proceed normally (unchanged from Phase 5b)
4. Log once (safe line, no token/secret) if lookup fails

**New Summary Count**: `skipped_false_positive` (number of findings suppressed due to false-positive feedback)

### HTTP API

**Base Path**: `/api/v1/feedback`

**Endpoints**:

#### POST /api/v1/feedback
Record manual feedback.

**Request**:
```json
{
  "scan_id": "scan-123",
  "finding_id": "finding-456",
  "verdict": "false_positive",
  "note": "This is an XSS in a test file, not in production"
}
```

**Responses**:
- `200 OK`: Feedback recorded
  ```json
  {
    "repo": "owner/repo",
    "fingerprint": "abc123def456...",
    "verdict": "false_positive",
    "source": "manual",
    "note": "...",
    "created_at": "2024-12-05T...",
    "updated_at": "2024-12-05T..."
  }
  ```
- `400 Bad Request`:
  - Invalid JSON or unknown fields
  - Request body > 8 KiB
  - Invalid verdict (not `false_positive` or `confirmed`)
  - Note > 300 characters
- `404 Not Found`: Scan or finding not found
- `409 Conflict`: Finding is not canonical in that scan

#### GET /api/v1/feedback?limit=100
List feedback records for the repo.

**Parameters**:
- `limit` (int, default 100, max 500): Number of records to return

**Response**:
- `200 OK`: Array of feedback records, newest first
  ```json
  [
    { ... },
    { ... }
  ]
  ```

#### DELETE /api/v1/feedback/{fingerprint}
Delete a manual feedback record.

**Responses**:
- `204 No Content`: Record deleted
- `404 Not Found`: Record not found
- `409 Conflict`: Record is github_label managed, cannot delete

#### POST /api/v1/feedback/sync
Sync feedback from GitHub labels.

**Responses**:
- `200 OK`: Sync complete
  ```json
  {
    "issues_scanned": 15,
    "false_positive": 3,
    "confirmed": 2,
    "added": 2,
    "updated": 1,
    "removed": 1,
    "conflicts": 0,
    "skipped_unparseable": 2,
    "complete": true,
    "error_msg": ""
  }
  ```
- `503 Service Unavailable`: `GITHUB_REPO` or `GITHUB_TOKEN` not configured
- `500 Internal Server Error`: Other errors during sync

**Write Deadline**: Extended by existing deadline extension helper for long-running operations.

### Configuration

**Environment Variables**:
- `FEEDBACK_FP_LABEL` (string, default `"false-positive"`): GitHub label name for false positives (case-insensitive matching)
- `FEEDBACK_CONFIRMED_LABEL` (string, default `"confirmed"`): GitHub label name for confirmed findings
- `FEEDBACK_SYNC_MAX_PAGES` (int, default `5`): Maximum pages to fetch from GitHub (100 issues per page)
- `GITHUB_REPO` (string): Repository in `owner/repo` format (required for sync, optional for manual recording)
- `GITHUB_TOKEN` (string): GitHub authentication token (required for sync)

**Invalid values** fall back to defaults with one safe log line (no secret revealed).

**Docker Compose**: Pass environment variables to the orchestrator service.

## Workflow: User Perspective

### Marking an Issue as False Positive

1. **User labels issue**: In GitHub, add label `false-positive` to any issue created by VulnTriage
2. **Run sync**: `POST /api/v1/feedback/sync`
   - Service fetches issues with label `vulntriage`
   - Extracts fingerprint from each issue body
   - Records verdict in `finding_feedback` table
3. **Result**: On next run, findings with that fingerprint will not create or update issues

### Confirming a Finding

1. **User labels issue**: Add label `confirmed` to the issue
2. **Run sync**: `POST /api/v1/feedback/sync`
3. **Result**: Feedback is recorded but finding continues to be managed (confirms the issue should exist)

### Manual Feedback via API

```bash
curl -X POST http://localhost:8080/api/v1/feedback \
  -H "Content-Type: application/json" \
  -d '{
    "scan_id": "scan-123",
    "finding_id": "finding-456",
    "verdict": "false_positive",
    "note": "Test file, not production code"
  }'

# Delete manual feedback
curl -X DELETE http://localhost:8080/api/v1/feedback/abc123def456...
```

## Safety Rules (Hard Constraints)

1. **No GitHub writes**: Sync only calls `ListIssues`, never creates, updates, closes, or labels.
2. **No real API calls in tests**: All tests use `httptest` servers and mock clients.
3. **No secrets in logs**: Token never appears in error messages, logs, or test output.
4. **Manual wins**: A manual feedback record is never overwritten by a github_label record.
5. **Ambiguous signal resolved**: If both false-positive and confirmed labels are present, treat as confirmed.
6. **Partial read safe**: If sync doesn't complete (page limit, error, rate limit), no deletions occur (`complete=false`).
7. **Request caps**: Body max 8 KiB, note max 300 characters.
8. **Input redaction**: Free text sanitized (control chars removed, secrets redacted, newlines stripped).

## Limitations

1. **Triage permissions required**: Anyone with repository triage access can add labels and therefore influence feedback (by design, matches GitHub's trust model).
2. **Suppression only**: Feedback only suppresses issue creation; it does not modify scores, analyses, or dashboard views.
3. **GitHub-sourced feedback has no explanation**: The `note` field is only populated for manual feedback. GitHub label syncs extract hints from the title but no user explanation.
4. **Dashboard not updated**: The dashboard (Phase 7b-2) will show feedback in a later phase.
5. **Edited body markers**: If a user edits an issue body and removes the marker, that issue cannot be matched to the original finding.
6. **LLM not aware**: The LLM analysis does not receive feedback signals or examples (Phase 7b-2 scope).

## Testing

### Unit Tests

Located in `orchestrator/internal/feedback/`:

- **parse_test.go**: Marker and title parsing (regex edge cases, hostile input)
- **github_test.go**: Realistic GitHub JSON response decoding (labels as objects, pull_request key, body marker)
- **service_test.go**: Service logic (record, sync, manual wins, cleanup, label case-insensitivity)

### Integration Points

- **Store tests** (fake_store.go, store_test.go): Feedback CRUD operations
- **Issue service tests** (issues/service_test.go): False positive suppression in create/update
- **API tests** (api/handlers_test.go): HTTP endpoints, error codes

### Running Tests

```bash
cd orchestrator
go test ./... -count=1
go vet ./...
gofmt -l . # must print nothing
```

## Files Changed

1. `orchestrator/migrations/006_finding_feedback.sql` – Schema
2. `orchestrator/internal/feedback/{types,parse,service}.go` – Feedback package
3. `orchestrator/internal/feedback/{parse_test,github_test,service_test}.go` – Tests
4. `orchestrator/internal/dedupe/store_iface.go` – Store interface extension
5. `orchestrator/internal/store/store.go` – Store implementation
6. `orchestrator/internal/api/fake_store.go` – Fake store for tests
7. `orchestrator/internal/issues/service.go` – FeedbackLookup integration (TODO Phase 7b-1 Final)
8. `orchestrator/cmd/orchestrator/main.go` – Env var wiring (TODO Phase 7b-1 Final)
9. `deploy/docker-compose.yml` – Env variable pass-through (TODO Phase 7b-1 Final)
10. `.env.example` – Configuration documentation (TODO Phase 7b-1 Final)
11. `docs/phases/phase-07b1-feedback-capture.md` – This document

## Next Steps (Phase 7b-2)

- Extend the dashboard to display feedback verdicts
- Collect LLM prompt examples (shown in feedback notes)
- Implement prompt engineering improvements based on feedback patterns
