# Phase 7a – Grafana Dashboard

## Overview

Phase 7a adds a read-only Grafana dashboard for visualizing VulnTriage security findings and triage status. The dashboard is provisioned entirely from files in the repository and runs as an optional Docker Compose profile named `dashboard`.

## What Was Built

### Database Views

Four SQL views are created by `dashboard/grafana/init-readonly-role.sh` on the first `docker compose up --profile dashboard`:

- **dash_scans**: aggregate scan metadata and metrics
  - scan_id, created_at, findings_total, canonical_total, duplicates_removed, reduction_pct, analyzed_ok, scored_total, avg_score, max_score

- **dash_scores**: canonical findings with their analysis and risk score
  - finding_id, scan_id, scan_created_at, score, priority, severity, source, file, line, cve, cwe, exploitable, confidence, computed_at

- **dash_findings_by_source**: findings grouped by source and severity
  - scan_id, source, severity, findings (count), canonical (count)

- **dash_issues**: GitHub issues grouped by repo, state, and priority
  - repo, state, last_priority, issues (count)

All views expose only structured columns (no free-text fields like description, reasoning, suggested_fix, error, or issue body).

### Read-Only Database Role

A PostgreSQL role `grafana_ro` is created with:
- **SELECT-only** permissions on the four views
- **No access** to base tables or any other objects
- **Connection limit**: 5 concurrent connections
- **Statement timeout**: 10 seconds per query
- **Default transaction**: read-only mode enforced at the role level
- **Password**: injected from the env variable `GRAFANA_DB_PASSWORD` (never hardcoded, never logged)

### Grafana Configuration

**Services** (run only with `--profile dashboard`):

1. **grafana-db-init**: one-shot initialization container
   - Waits for PostgreSQL to be healthy (up to 60 seconds)
   - Applies `dashboard-views.sql` to create the views
   - Creates or updates the `grafana_ro` role and grants permissions
   - Exits with status 0 on success, non-zero on failure

2. **grafana**: Grafana server
   - Image: `grafana/grafana:13.3.2`
   - Admin password: injected from `GRAFANA_ADMIN_PASSWORD`
   - Security hardening:
     - Anonymous access disabled
     - Sign-up disabled
     - Analytics and update checks disabled
   - Port: **127.0.0.1:3000:3000** (loopback only, local access only)
   - Datasource: PostgreSQL (uid `vulntriage-pg`), read-only via `grafana_ro` role
   - State volume: `grafana_data` (persists dashboards and settings)

### Dashboard: VulnTriage Overview

**UID**: `vulntriage-overview`  
**Default time range**: 90 days ago to now  
**Refresh rate**: 30 seconds  
**Tags**: `["vulntriage"]`

**Variables**:
- `scan` (query variable): single-select dropdown of scan IDs, ordered by recency (last 50), required

**Panels** (8 total):

1. **Total Scans** (Stat): count of unique scans in `dash_scans`
2. **Alert Reduction %** (Stat): reduction percentage for selected scan (`reduction_pct`)
3. **Average Score** (Stat): average risk score for selected scan (`avg_score`)
4. **Findings Over Time** (Time series): total vs canonical findings per scan over time, with $__timeFilter
5. **Priority Distribution** (Bar chart): findings by priority (critical, high, medium, low) for selected scan
6. **Top 10 Risks** (Table): top 10 findings by score, showing score, priority, file:line, CVE/CWE, exploitable, confidence
7. **Findings by Source and Severity** (Bar chart): findings grouped by scanner and severity for selected scan
8. **Issues by Repo and State** (Bar chart): GitHub issues grouped by repo and state

All queries:
- Use raw SQL mode (`rawQuery: true`)
- Use parameterized variables (`${scan:sqlstring}`)
- Include `LIMIT` clauses (10 for top risks, 100 for issues)
- Use `$__timeFilter(created_at)` for time-series queries
- Select only needed columns (never `SELECT *`)
- Contain only `SELECT` statements

## Running the Dashboard

### Prerequisites

Set environment variables in `.env` (or pass via `--env-file` or `-e`):

```bash
export GRAFANA_ADMIN_PASSWORD="your-secure-password"
export GRAFANA_DB_PASSWORD="your-secure-db-password"
```

### Start the Dashboard Profile

```bash
cd deploy
docker compose --profile dashboard up -d
```

This starts:
1. PostgreSQL (unchanged)
2. `grafana-db-init`: waits for PostgreSQL, creates views, sets up role, then exits
3. `grafana`: waits for init to complete, then starts

### Access Grafana

- **URL**: http://127.0.0.1:3000
- **Username**: `admin`
- **Password**: value of `GRAFANA_ADMIN_PASSWORD`
- **Dashboard**: "VulnTriage Overview" should appear in the sidebar under "VulnTriage"

### Verify the Setup

1. **Check Grafana health**:
   ```bash
   curl http://127.0.0.1:3000/api/health
   ```

2. **Verify the datasource**:
   - In Grafana, go to Administration → Data sources
   - Confirm "VulnTriage" (uid: `vulntriage-pg`) is marked as default and healthy

3. **Test read-only enforcement**:
   ```bash
   # Connect as grafana_ro and attempt a SELECT on a base table (should be denied):
   docker exec vulntriage-postgres psql -U grafana_ro -d vulntriage -c "SELECT * FROM findings LIMIT 1"
   # Should output: ERROR: permission denied for relation findings

   # Attempt a DELETE (should be denied):
   docker exec vulntriage-postgres psql -U grafana_ro -d vulntriage -c "DELETE FROM findings WHERE id='test'"
   # Should output: ERROR: permission denied for relation findings
   ```

4. **Verify view access**:
   ```bash
   docker exec vulntriage-postgres psql -U grafana_ro -d vulntriage -c "SELECT COUNT(*) FROM dash_scans"
   # Should succeed and return a row count
   ```

## Default Behavior (No Profile)

The default `docker compose up` without `--profile dashboard` behaves exactly as before:

- Starts only PostgreSQL, orchestrator, and llm-service
- No Grafana services run
- No new dependencies or volumes created
- Existing workflows unaffected

## Limitations

1. **Local Database Only**
   - The dashboard reads the LOCAL PostgreSQL database in the Docker Compose environment.
   - CI/CD runners use ephemeral, throwaway databases. The dashboard cannot visualize CI pipeline results.
   - For CI metrics, integrate with a persistent external database or add a data warehouse.

2. **No MTTR (Mean Time to Remediate) Panel**
   - The current schema does not track when issues are closed or reopened.
   - To measure MTTR, the schema would need to record closure timestamps.
   - This can be added in a future phase if required.

3. **Views Recreated on Init**
   - Every time `grafana-db-init` runs, it drops and recreates the views.
   - If the schema changes (e.g., columns added/removed), existing dashboard panels may break.
   - This is by design to ensure consistency; manually test panel queries after schema changes.

4. **State Persistence**
   - Grafana state (users, settings, dashboard modifications) is stored in the `grafana_data` named volume.
   - If the volume is deleted, Grafana reverts to its initial provisioned state.
   - To reset Grafana, run `docker volume rm <compose-project>_grafana_data`.

5. **No Anonymous Access**
   - The dashboard requires authentication.
   - Grafana's admin password must be set in the environment.
   - To share the dashboard, create additional Grafana user accounts via the UI.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│          Docker Compose (profile: dashboard)         │
├─────────────────────────────────────────────────────┤
│                                                       │
│  postgres:5432 (PostgreSQL 16-alpine)               │
│  ├─ scans, findings, analyses, finding_scores       │
│  ├─ github_issues                                   │
│  └─ dash_* views (created by grafana-db-init)       │
│                                                       │
│  grafana-db-init (one-shot)                         │
│  ├─ Waits for postgres health                       │
│  ├─ Applies dashboard-views.sql                     │
│  ├─ Creates/updates grafana_ro role                 │
│  └─ Grants SELECT on views only                     │
│                                                       │
│  grafana:3000 (Grafana 13.3.2)                      │
│  ├─ Datasource: postgres (via grafana_ro)           │
│  ├─ Dashboard: VulnTriage Overview (uid: xxx)       │
│  ├─ Provision: dashboards.yml, datasources/vulntriage.yml
│  └─ Port: 127.0.0.1:3000 (loopback only)            │
│                                                       │
└─────────────────────────────────────────────────────┘
```

## Files Modified/Created

- `dashboard/grafana/dashboard-views.sql` – SQL views
- `dashboard/grafana/init-readonly-role.sh` – Init script (POSIX sh)
- `dashboard/grafana/provisioning/datasources/vulntriage.yml` – Datasource config
- `dashboard/grafana/provisioning/dashboards/dashboards.yml` – Dashboard provider
- `dashboard/grafana/dashboards/vulntriage-overview.json` – Dashboard JSON
- `deploy/docker-compose.yml` – Added grafana-db-init and grafana services, volumes
- `.env.example` – Added GRAFANA_ADMIN_PASSWORD, GRAFANA_DB_PASSWORD
- `docs/phases/phase-07a-dashboard.md` – This file

## Security Notes

1. **Credentials in Environment Variables**
   - Both `GRAFANA_ADMIN_PASSWORD` and `GRAFANA_DB_PASSWORD` are injected via environment, never hardcoded.
   - In `.env.example`, they are empty placeholders.
   - In CI/CD, use secret management (GitHub Secrets, AWS Secrets Manager, etc.).

2. **Read-Only Database Role**
   - The `grafana_ro` role cannot modify, delete, or create any objects.
   - SQL injection is mitigated by the query permission model and statement timeout.
   - Parameterized queries using `${scan:sqlstring}` prevent direct interpolation.

3. **Loopback Port Only**
   - Grafana listens only on 127.0.0.1:3000, preventing accidental exposure on a public network interface.
   - To access remotely, use a reverse proxy (nginx, Caddy) or port-forward via SSH.

4. **No Free-Text Data in Views**
   - Views exclude description, reasoning, suggested_fix, error, and issue body.
   - This prevents leakage of potentially sensitive code context to the Grafana UI.

## Next Steps

- Monitor the dashboard for trends in findings, scores, and issue resolution.
- Customize panels or create additional dashboards by editing the JSON or using Grafana's UI.
- Integrate with alerting if needed (e.g., notify on high-scoring findings).
- For CI/CD visibility, set up a persistent warehouse and modify the datasource configuration.
