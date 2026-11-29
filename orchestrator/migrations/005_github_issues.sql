-- Phase 5b: GitHub issues tracking table
CREATE TABLE IF NOT EXISTS github_issues (
    repo TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    issue_number INTEGER NOT NULL,
    issue_url TEXT NOT NULL,
    state TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    last_score INTEGER,
    last_priority TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (repo, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_github_issues_updated ON github_issues(updated_at);
