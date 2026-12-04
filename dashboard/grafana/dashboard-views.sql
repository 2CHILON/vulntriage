BEGIN TRANSACTION;

DROP VIEW IF EXISTS dash_scans CASCADE;
DROP VIEW IF EXISTS dash_scores CASCADE;
DROP VIEW IF EXISTS dash_findings_by_source CASCADE;
DROP VIEW IF EXISTS dash_issues CASCADE;

CREATE VIEW dash_scans AS
SELECT
    s.id AS scan_id,
    s.created_at,
    COUNT(f.id) AS findings_total,
    COUNT(CASE WHEN f.is_canonical THEN 1 END) AS canonical_total,
    COUNT(f.id) - COUNT(CASE WHEN f.is_canonical THEN 1 END) AS duplicates_removed,
    CASE
        WHEN COUNT(f.id) = 0 THEN 0.0
        ELSE ROUND(100.0 * (COUNT(f.id) - COUNT(CASE WHEN f.is_canonical THEN 1 END)) / COUNT(f.id), 2)
    END AS reduction_pct,
    COUNT(CASE WHEN a.status = 'ok' THEN 1 END) AS analyzed_ok,
    COUNT(CASE WHEN fs.score IS NOT NULL THEN 1 END) AS scored_total,
    CASE
        WHEN COUNT(fs.score) = 0 THEN NULL
        ELSE ROUND(AVG(fs.score)::NUMERIC, 1)
    END AS avg_score,
    MAX(fs.score) AS max_score
FROM scans s
LEFT JOIN findings f ON s.id = f.scan_id
LEFT JOIN analyses a ON f.id = a.finding_id
LEFT JOIN finding_scores fs ON f.id = fs.finding_id
GROUP BY s.id, s.created_at;

CREATE VIEW dash_scores AS
SELECT
    f.id AS finding_id,
    f.scan_id,
    s.created_at AS scan_created_at,
    fs.score,
    fs.priority,
    f.severity,
    f.source,
    f.file,
    f.line,
    f.cve,
    f.cwe,
    a.exploitable,
    a.confidence,
    a.updated_at AS computed_at
FROM findings f
JOIN scans s ON f.scan_id = s.id
LEFT JOIN finding_scores fs ON f.id = fs.finding_id
LEFT JOIN analyses a ON f.id = a.finding_id;

CREATE VIEW dash_findings_by_source AS
SELECT
    f.scan_id,
    f.source,
    f.severity,
    COUNT(f.id) AS findings,
    COUNT(CASE WHEN f.is_canonical THEN 1 END) AS canonical
FROM findings f
GROUP BY f.scan_id, f.source, f.severity;

CREATE VIEW dash_issues AS
SELECT
    gi.repo,
    gi.state,
    gi.last_priority,
    COUNT(gi.fingerprint) AS issues
FROM github_issues gi
GROUP BY gi.repo, gi.state, gi.last_priority;

COMMIT;
