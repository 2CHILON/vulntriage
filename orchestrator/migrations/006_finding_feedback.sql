-- Phase 7b-1: Feedback capture table
CREATE TABLE IF NOT EXISTS finding_feedback (
    repo TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('false_positive', 'confirmed')),
    source TEXT NOT NULL CHECK (source IN ('github_label', 'manual')),
    issue_number INTEGER,
    cve TEXT,
    cwe TEXT,
    file_hint TEXT,
    priority_hint TEXT,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (repo, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_finding_feedback_source ON finding_feedback(source);
CREATE INDEX IF NOT EXISTS idx_finding_feedback_updated ON finding_feedback(updated_at);
