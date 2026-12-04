---
agent: agent
description: Phase 7a – read-only Grafana dashboard over the VulnTriage database, provisioned as code
---
Implement Phase 7a of VulnTriage ONLY, following .github/copilot-instructions.md and the repo layout in it.

TOKEN BUDGET (strict):
- Never open files under testdata/sarif/ in full. Never re-read a file you just wrote.
- Do NOT run docker or docker compose. The user runs them. You may only run: `git branch --show-current`, `bash -n` on scripts, `python -m json.tool` on JSON files, and read-only greps.
- Write the dashboard JSON in ONE create_file call. Keep each one-line file summary to one line.

PINNED VERSION (given by the user): GRAFANA_IMAGE = grafana/grafana:13.3.2
If it still contains "<" or ">", STOP and tell me.

BEFORE ANYTHING ELSE:
- Run `git branch --show-current`. If it is not `phase-7a-dashboard`, STOP and tell me.
- Read: all files in orchestrator/migrations/, deploy/docker-compose.yml, .env.example, and `ls dashboard/`. Do not read anything else.
- Summarize in at most 10 lines. In particular report: (a) the database service name, image and tag, healthcheck, and the exact env variable names the compose file uses for the database name, user and password; (b) the exact table and column names of scans, findings (including dedupe_group_id and is_canonical), analyses, finding_scores and github_issues; (c) whether the scans table has a created_at (or equivalent) timestamp column. If the postgres image is older than version 15, STOP and tell me.
- If the existing code contradicts this prompt, tell me instead of guessing.

GOAL: a Grafana dashboard, provisioned entirely from files in the repo, that shows scan trends, alert reduction after dedupe, priority distribution, top risks and issue status, reading the VulnTriage Postgres database through a READ-ONLY role. It is an OPTIONAL docker compose profile named "dashboard"; the default `docker compose up` must behave exactly as before. NO change to Go or Python code, workflows, migrations or app tables. NO `.github/` changes. NO new Go or Python dependency.

HARD SECURITY RULES (non-negotiable):
1. Both new compose services use `profiles: ["dashboard"]`. Existing services are not modified.
2. Grafana publishes its port on loopback only: "127.0.0.1:3000:3000".
3. Grafana settings via env: anonymous access OFF, sign-up OFF, analytics reporting OFF, update checks OFF. The admin password comes from GRAFANA_ADMIN_PASSWORD. No password, token or key literal anywhere in the repo.
4. The datasource password comes from the env variable GRAFANA_DB_PASSWORD (Grafana expands env variables in provisioning files). It is never written to a file, logged or placed in process arguments.
5. The database role grafana_ro: LOGIN only (no superuser, createdb, createrole), CONNECTION LIMIT 5, default_transaction_read_only = on, statement_timeout = '10s', SELECT granted ONLY on the dash_* views and nothing else (no table grants, no write grants).
6. The dash_* views expose NO free-text columns: no description, reasoning, suggested_fix, error or issue body.
7. Dashboard SQL: SELECT only; never SELECT *; every dashboard-variable use is written ${scan:sqlstring}; table queries have a LIMIT; time-series queries use $__timeFilter(...).
8. Everything is created idempotently, so rerunning it is safe.

SCOPE (paths follow the repo layout):
1. dashboard/grafana/dashboard-views.sql – DROP VIEW IF EXISTS ... then CREATE VIEW, in one transaction, for exactly these views and columns (adapt only to the real table and column names you found):
   - dash_scans: scan_id, created_at, findings_total, canonical_total, duplicates_removed, reduction_pct (numeric, 0 when findings_total is 0), analyzed_ok, scored_total, avg_score (numeric, one decimal), max_score.
   - dash_scores: finding_id, scan_id, scan_created_at, score, priority, severity, source, file, line, cve, cwe, exploitable (boolean, null when there is no analysis), confidence, computed_at.
   - dash_findings_by_source: scan_id, source, severity, findings (count), canonical (count).
   - dash_issues: repo, state, last_priority, issues (count).
2. dashboard/grafana/init-readonly-role.sh (POSIX sh, `set -eu`, `set +x`, a shebang): waits with pg_isready for the database (give up after about 60 seconds with a clear message), applies dashboard-views.sql with ON_ERROR_STOP, creates the role grafana_ro if missing or updates its password if it exists, applies the settings from rule 5, grants SELECT on the four views. The password is read INSIDE psql with \getenv, and the missing-role case uses \gset and \if; no shell interpolation of the password and nothing printed about it. Print only short progress lines.
3. dashboard/grafana/provisioning/datasources/vulntriage.yml – one PostgreSQL datasource: name "VulnTriage", type postgres, fixed uid vulntriage-pg, url <db service>:5432, database name, user grafana_ro, password from $GRAFANA_DB_PASSWORD, sslmode disable (internal compose network), isDefault true, editable false.
4. dashboard/grafana/provisioning/dashboards/dashboards.yml – one file provider pointing at the mounted dashboards folder, disableDeletion true, allowUiUpdates false.
5. dashboard/grafana/dashboards/vulntriage-overview.json – uid vulntriage-overview, title "VulnTriage Overview", default time range now-90d to now, refresh 30s, tags ["vulntriage"], one query variable `scan` (SELECT scan_id AS __text, scan_id AS __value FROM dash_scans ORDER BY created_at DESC LIMIT 50; single value, no "All"). Panels, with datasource {"type":"postgres","uid":"vulntriage-pg"} on every panel and target, queries in code mode (rawQuery true, rawSql), and at most these 8 panels, nothing more:
   1. Stat: total scans. 2. Stat: alert reduction % of the selected scan. 3. Stat: average score of the selected scan.
   4. Time series: findings_total vs canonical_total per scan over time ($__timeFilter on created_at).
   5. Bar chart: findings per priority for the selected scan (priority order critical, high, medium, low).
   6. Table: top 10 risks of the selected scan (score, priority, file:line, CVE or CWE, exploitable, confidence), LIMIT 10.
   7. Bar chart: findings by source and severity for the selected scan.
   8. Bar chart or table: issues by repo, state and last_priority.
   Validate the file with `python -m json.tool`. Use "schemaVersion": 39.
6. deploy/docker-compose.yml – add, under profile "dashboard": a one-shot service grafana-db-init (the SAME image as the database service, depends_on the database being healthy, restart "no", mounting the two dashboard/grafana files read-only, env for the database host, port, name, user and password taken from the variables the compose file already uses, plus GRAFANA_DB_PASSWORD, entrypoint running the script with sh); and a service grafana (the pinned image, depends_on grafana-db-init with condition service_completed_successfully, port 127.0.0.1:3000:3000, the env from rules 3 and 4, read-only mounts of the provisioning folders and the dashboards folder, a named volume grafana-data for its state, a healthcheck on /api/health). Relative paths must resolve from deploy/ (../dashboard/grafana/...).
7. .env.example: add GRAFANA_ADMIN_PASSWORD= and GRAFANA_DB_PASSWORD= with comments (generate them locally, never commit real values). EMPTY placeholders only.
8. docs/phases/phase-07a-dashboard.md: what was built, the profile and how to start it, the read-only role and the views (columns), the panel list, and an honest LIMITATIONS section: the dashboard only reads the LOCAL database (CI runners use throwaway databases), there is no MTTR panel because issue closure times are not tracked, the views are recreated by the init job, and Grafana state lives in a named volume.

OUT OF SCOPE: alerting, a React dashboard, mean time to remediate, changes to the Go or Python code, migrations, workflows, anything under .github/.

RULES:
- First give me a short plan listing files in order and WAIT for my "go".
- Create ONE file at a time with a one-line summary after each.
- Do NOT run state-changing git commands (add, commit, push, branch, merge, reset).
- Do NOT weaken a rule to make something work. If a rule cannot be met, tell me.

WHEN DONE, give me exactly this and then STOP:
A. The outputs, shown in full, of: `bash -n dashboard/grafana/init-readonly-role.sh`; `python -m json.tool dashboard/grafana/dashboards/vulntriage-overview.json > /dev/null && echo JSON OK`; a grep proving no dashboard query contains `SELECT *` or any of INSERT, UPDATE, DELETE, DROP, ALTER, TRUNCATE, GRANT (the grep must print nothing); a grep counting the panels (must be at most 8); a grep proving every panel references the uid vulntriage-pg; a grep showing "127.0.0.1:3000" in the compose file. Then give me the exact commands for ME to run: validate the compose file with the profile, start the dashboard profile, open Grafana, test the datasource, and two safety checks (connect as grafana_ro and try both a SELECT on a base table and a DELETE: both must be denied).
B. A SELF-AUDIT table, one row per scope item 1 to 8, with PASS, FAIL or NOT DONE and EVIDENCE (file path plus the exact grep line). Count the rows correctly. No PASS without evidence.
C. `git status --short` output, confirming only dashboard/, deploy/docker-compose.yml, .env.example and docs/ changed, and nothing under .github/.
D. ONE COMMIT MESSAGE PER FILE: every created or modified file with its own conventional-commit message in a sensible order (views and scripts first), then a copy-pasteable bash block with one line per file: git add <path> && git commit -m "<message>".
E. The branch name (phase-7a-dashboard), a PR title and a PR description.
Then say "Phase 7a complete – awaiting review".