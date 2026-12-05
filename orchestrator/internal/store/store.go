package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/2CHILON/vulntriage/orchestrator/internal/analysis"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

// Store provides access to the Postgres database.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore creates a new Store with the given connection pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// InsertFinding inserts a single finding into the database.
func (s *Store) InsertFinding(ctx context.Context, finding model.Finding) error {
	query := `
		INSERT INTO findings (id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (id) DO NOTHING
	`
	_, err := s.pool.Exec(ctx, query,
		finding.ID,
		finding.ScanID,
		finding.Source,
		finding.Severity,
		finding.File,
		finding.Line,
		finding.CWE,
		finding.CVE,
		finding.Description,
		finding.DedupeGroupID,
		finding.IsCanonical,
		finding.DedupeReason,
		finding.CreatedAt,
	)
	return err
}

// InsertFindings inserts multiple findings into the database, respecting ON CONFLICT (id) DO NOTHING.
// Returns the count of findings actually inserted (not duplicated by existing IDs).
func (s *Store) InsertFindings(ctx context.Context, findings []model.Finding) (int, error) {
	inserted := 0
	for _, finding := range findings {
		count, err := s.insertFindingWithCount(ctx, finding)
		if err != nil {
			return inserted, fmt.Errorf("failed to insert finding: %w", err)
		}
		inserted += count
	}
	return inserted, nil
}

// insertFindingWithCount inserts a single finding and returns 1 if inserted, 0 if skipped (conflict).
func (s *Store) insertFindingWithCount(ctx context.Context, finding model.Finding) (int, error) {
	query := `
		INSERT INTO findings (id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (id) DO NOTHING
	`
	tag, err := s.pool.Exec(ctx, query,
		finding.ID,
		finding.ScanID,
		finding.Source,
		finding.Severity,
		finding.File,
		finding.Line,
		finding.CWE,
		finding.CVE,
		finding.Description,
		finding.DedupeGroupID,
		finding.IsCanonical,
		finding.DedupeReason,
		finding.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	// pgx returns number of rows affected; ON CONFLICT DO NOTHING returns 0 if skipped
	if tag.RowsAffected() > 0 {
		return 1, nil
	}
	return 0, nil
}

// InsertScan inserts a scan record into the database.
func (s *Store) InsertScan(ctx context.Context, scanID string, toolName string) error {
	query := `
		INSERT INTO scans (id, tool_name)
		VALUES ($1, $2)
		ON CONFLICT (id) DO NOTHING
	`
	_, err := s.pool.Exec(ctx, query, scanID, toolName)
	return err
}

// ListFindings returns all findings for a given scan.
func (s *Store) ListFindings(ctx context.Context, scanID string) ([]model.Finding, error) {
	query := `
		SELECT id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at
		FROM findings
		WHERE scan_id = $1
		ORDER BY created_at DESC
	`
	rows, err := s.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []model.Finding
	for rows.Next() {
		var f model.Finding
		if err := rows.Scan(&f.ID, &f.ScanID, &f.Source, &f.Severity, &f.File, &f.Line, &f.CWE, &f.CVE, &f.Description, &f.DedupeGroupID, &f.IsCanonical, &f.DedupeReason, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan row: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// GetFinding returns a single finding by ID.
func (s *Store) GetFinding(ctx context.Context, findingID string) (*model.Finding, error) {
	query := `
		SELECT id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at
		FROM findings
		WHERE id = $1
	`
	var f model.Finding
	err := s.pool.QueryRow(ctx, query, findingID).Scan(
		&f.ID, &f.ScanID, &f.Source, &f.Severity, &f.File, &f.Line, &f.CWE, &f.CVE, &f.Description, &f.DedupeGroupID, &f.IsCanonical, &f.DedupeReason, &f.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// UpdateFindingDedup updates the deduplication fields of a finding.
func (s *Store) UpdateFindingDedup(ctx context.Context, findingID, dedupeGroupID string, isCanonical bool, reason string) error {
	query := `
		UPDATE findings
		SET dedupe_group_id = $1, is_canonical = $2, dedup_reason = $3
		WHERE id = $4
	`
	_, err := s.pool.Exec(ctx, query, dedupeGroupID, isCanonical, reason, findingID)
	return err
}

// ListCanonicalFindings returns only the canonical findings for a given scan.
func (s *Store) ListCanonicalFindings(ctx context.Context, scanID string) ([]model.Finding, error) {
	query := `
		SELECT id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at
		FROM findings
		WHERE scan_id = $1 AND is_canonical = true
		ORDER BY severity DESC, created_at DESC
	`
	rows, err := s.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []model.Finding
	for rows.Next() {
		var f model.Finding
		if err := rows.Scan(&f.ID, &f.ScanID, &f.Source, &f.Severity, &f.File, &f.Line, &f.CWE, &f.CVE, &f.Description, &f.DedupeGroupID, &f.IsCanonical, &f.DedupeReason, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan row: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// ScanExists checks if a scan record exists for the given scanID.
func (s *Store) ScanExists(ctx context.Context, scanID string) (bool, error) {
	query := `SELECT 1 FROM scans WHERE id = $1`
	var exists int
	err := s.pool.QueryRow(ctx, query, scanID).Scan(&exists)
	if err != nil {
		if err.Error() == "no rows in result set" {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ListAllFindingsByScan returns all findings for a scan (used by DedupeScan).
func (s *Store) ListAllFindingsByScan(ctx context.Context, scanID string) ([]model.Finding, error) {
	query := `
		SELECT id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at
		FROM findings
		WHERE scan_id = $1
		ORDER BY created_at ASC
	`
	rows, err := s.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []model.Finding
	for rows.Next() {
		var f model.Finding
		if err := rows.Scan(&f.ID, &f.ScanID, &f.Source, &f.Severity, &f.File, &f.Line, &f.CWE, &f.CVE, &f.Description, &f.DedupeGroupID, &f.IsCanonical, &f.DedupeReason, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan row: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// ReplaceDedupeResults atomically clears and rewrites all dedupe metadata for a scan and its dedupe_groups.
// This is called by DedupeScan after re-deduplicating all findings for a scan.
func (s *Store) ReplaceDedupeResults(ctx context.Context, scanID string, findings []model.Finding) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// Clear all dedupe metadata for this scan's findings
	_, err = tx.Exec(ctx, `
		UPDATE findings
		SET dedupe_group_id = NULL, is_canonical = FALSE, dedup_reason = NULL
		WHERE scan_id = $1
	`, scanID)
	if err != nil {
		return fmt.Errorf("failed to clear dedupe metadata: %w", err)
	}

	// Clear all dedupe_groups entries for this scan
	_, err = tx.Exec(ctx, `DELETE FROM dedupe_groups WHERE scan_id = $1`, scanID)
	if err != nil {
		return fmt.Errorf("failed to clear dedupe groups: %w", err)
	}

	// Update findings with new dedupe metadata
	for _, f := range findings {
		_, err := tx.Exec(ctx, `
			UPDATE findings
			SET dedupe_group_id = $1, is_canonical = $2, dedup_reason = $3
			WHERE id = $4
		`, f.DedupeGroupID, f.IsCanonical, f.DedupeReason, f.ID)
		if err != nil {
			return fmt.Errorf("failed to update finding dedupe metadata: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// Analysis represents a stored analysis result.
type Analysis struct {
	FindingID     string
	ScanID        string
	Status        string // ok | analysis_failed | skipped
	Exploitable   *bool
	Confidence    *float64
	Priority      *string
	Reasoning     string
	SuggestedFix  string
	Provider      string
	PromptVersion string
	Error         string
}

// UpsertAnalysis stores or updates an analysis result (upsert on finding_id).
func (s *Store) UpsertAnalysis(ctx context.Context, a *analysis.Analysis) error {
	query := `
		INSERT INTO analyses (finding_id, scan_id, status, exploitable, confidence, priority, reasoning, suggested_fix, provider, prompt_version, error, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
		ON CONFLICT (finding_id) DO UPDATE SET
			status = EXCLUDED.status,
			exploitable = EXCLUDED.exploitable,
			confidence = EXCLUDED.confidence,
			priority = EXCLUDED.priority,
			reasoning = EXCLUDED.reasoning,
			suggested_fix = EXCLUDED.suggested_fix,
			provider = EXCLUDED.provider,
			prompt_version = EXCLUDED.prompt_version,
			error = EXCLUDED.error,
			updated_at = now()
	`
	_, err := s.pool.Exec(ctx, query,
		a.FindingID,
		a.ScanID,
		a.Status,
		a.Exploitable,
		a.Confidence,
		a.Priority,
		a.Reasoning,
		a.SuggestedFix,
		a.Provider,
		a.PromptVersion,
		a.Error,
	)
	return err
}

// GetAnalysis retrieves an analysis by finding ID.
func (s *Store) GetAnalysis(ctx context.Context, findingID string) (*analysis.Analysis, error) {
	query := `
		SELECT finding_id, scan_id, status, exploitable, confidence, priority, reasoning, suggested_fix, provider, prompt_version, error
		FROM analyses
		WHERE finding_id = $1
	`
	var a analysis.Analysis
	err := s.pool.QueryRow(ctx, query, findingID).Scan(
		&a.FindingID,
		&a.ScanID,
		&a.Status,
		&a.Exploitable,
		&a.Confidence,
		&a.Priority,
		&a.Reasoning,
		&a.SuggestedFix,
		&a.Provider,
		&a.PromptVersion,
		&a.Error,
	)
	if err != nil {
		if err.Error() == "no rows in result set" {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query analysis: %w", err)
	}
	return &a, nil
}

// ListAnalysesByScan retrieves analyses for a scan (canonical findings only).
func (s *Store) ListAnalysesByScan(ctx context.Context, scanID string) ([]analysis.Analysis, error) {
	query := `
		SELECT a.finding_id, a.scan_id, a.status, a.exploitable, a.confidence, a.priority, a.reasoning, a.suggested_fix, a.provider, a.prompt_version, a.error
		FROM analyses a
		JOIN findings f ON a.finding_id = f.id
		WHERE a.scan_id = $1 AND f.is_canonical = true
		ORDER BY a.updated_at DESC
	`
	rows, err := s.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to query analyses: %w", err)
	}
	defer rows.Close()

	var results []analysis.Analysis
	for rows.Next() {
		var a analysis.Analysis
		if err := rows.Scan(
			&a.FindingID,
			&a.ScanID,
			&a.Status,
			&a.Exploitable,
			&a.Confidence,
			&a.Priority,
			&a.Reasoning,
			&a.SuggestedFix,
			&a.Provider,
			&a.PromptVersion,
			&a.Error,
		); err != nil {
			return nil, fmt.Errorf("failed to scan analysis row: %w", err)
		}
		results = append(results, a)
	}

	return results, rows.Err()
}

// ReplaceScores atomically clears and rewrites all scores for a scan.
// This stores scores for canonical findings only; previous scores are removed.
func (s *Store) ReplaceScores(ctx context.Context, scanID string, scores []scoring.StoredScore) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// Delete all existing scores for this scan
	_, err = tx.Exec(ctx, `DELETE FROM finding_scores WHERE scan_id = $1`, scanID)
	if err != nil {
		return fmt.Errorf("failed to delete old scores: %w", err)
	}

	// Insert new scores
	for _, score := range scores {
		query := `
			INSERT INTO finding_scores (finding_id, scan_id, score, priority, breakdown, computed_at)
			VALUES ($1, $2, $3, $4, $5, now())
		`
		breakdownJSON, err := marshalJSON(score.Breakdown)
		if err != nil {
			return fmt.Errorf("failed to marshal breakdown: %w", err)
		}

		_, err = tx.Exec(ctx, query,
			score.FindingID,
			score.ScanID,
			score.Score,
			score.Priority,
			breakdownJSON,
		)
		if err != nil {
			return fmt.Errorf("failed to insert score: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// ListScoresByScan retrieves ranked scores for a scan, joined with finding metadata.
func (s *Store) ListScoresByScan(ctx context.Context, scanID string) ([]scoring.ScoredFinding, error) {
	query := `
		SELECT fs.finding_id, fs.scan_id, fs.score, fs.priority, 
		       f.severity, f.source, f.file, f.line, f.cve, f.cwe, 
		       fs.breakdown, fs.computed_at
		FROM finding_scores fs
		JOIN findings f ON fs.finding_id = f.id
		WHERE fs.scan_id = $1
		ORDER BY fs.score DESC, 
		         CASE f.severity
		           WHEN 'critical' THEN 4
		           WHEN 'high' THEN 3
		           WHEN 'medium' THEN 2
		           WHEN 'low' THEN 1
		           ELSE 0
		         END DESC,
		         fs.finding_id ASC
	`

	rows, err := s.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []scoring.ScoredFinding
	for rows.Next() {
		var sf scoring.ScoredFinding
		var breakdown []byte
		var computedAt interface{}

		if err := rows.Scan(
			&sf.FindingID,
			&sf.ScanID,
			&sf.Score,
			&sf.Priority,
			&sf.Severity,
			&sf.Source,
			&sf.File,
			&sf.Line,
			&sf.CVE,
			&sf.CWE,
			&breakdown,
			&computedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan score row: %w", err)
		}

		if computedAt != nil {
			sf.ComputedAt = fmt.Sprint(computedAt)
		}

		// Parse breakdown JSON
		if breakdown != nil {
			var bd interface{}
			if err := unmarshalJSON(breakdown, &bd); err == nil {
				sf.Breakdown = bd
			}
		}

		results = append(results, sf)
	}

	return results, rows.Err()
}

// ListFindingsByGroupID returns all findings in a dedupe group.
func (s *Store) ListFindingsByGroupID(ctx context.Context, dedupeGroupID string) ([]model.Finding, error) {
	query := `
		SELECT id, scan_id, source, severity, file, line, cwe, cve, description, dedupe_group_id, is_canonical, dedup_reason, created_at
		FROM findings
		WHERE dedupe_group_id = $1
		ORDER BY line ASC, id ASC
	`
	rows, err := s.pool.Query(ctx, query, dedupeGroupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []model.Finding
	for rows.Next() {
		var f model.Finding
		if err := rows.Scan(&f.ID, &f.ScanID, &f.Source, &f.Severity, &f.File, &f.Line, &f.CWE, &f.CVE, &f.Description, &f.DedupeGroupID, &f.IsCanonical, &f.DedupeReason, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan row: %w", err)
		}
		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// UpsertIssueLink stores or updates a GitHub issue link.
func (s *Store) UpsertIssueLink(ctx context.Context, repo, fingerprint string, issueNumber int, issueURL, state, bodyHash string, lastScore int, lastPriority string) error {
	query := `
		INSERT INTO github_issues (repo, fingerprint, issue_number, issue_url, state, body_hash, last_score, last_priority, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), now())
		ON CONFLICT (repo, fingerprint) DO UPDATE SET
			issue_number = EXCLUDED.issue_number,
			issue_url = EXCLUDED.issue_url,
			state = EXCLUDED.state,
			body_hash = EXCLUDED.body_hash,
			last_score = EXCLUDED.last_score,
			last_priority = EXCLUDED.last_priority,
			updated_at = now()
	`
	_, err := s.pool.Exec(ctx, query, repo, fingerprint, issueNumber, issueURL, state, bodyHash, lastScore, lastPriority)
	return err
}

// GetIssueLink retrieves a stored GitHub issue link.
func (s *Store) GetIssueLink(ctx context.Context, repo, fingerprint string) (interface{}, error) {
	query := `
		SELECT repo, fingerprint, issue_number, issue_url, state, body_hash, last_score, last_priority, created_at, updated_at
		FROM github_issues
		WHERE repo = $1 AND fingerprint = $2
	`
	var link IssueLink
	err := s.pool.QueryRow(ctx, query, repo, fingerprint).Scan(
		&link.Repo, &link.Fingerprint, &link.IssueNumber, &link.IssueURL, &link.State, &link.BodyHash, &link.LastScore, &link.LastPriority, &link.CreatedAt, &link.UpdatedAt,
	)
	if err != nil {
		if err.Error() == "no rows in result set" {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query issue link: %w", err)
	}
	return &link, nil
}

// IssueLink represents a stored GitHub issue link.
type IssueLink struct {
	Repo         string
	Fingerprint  string
	IssueNumber  int
	IssueURL     string
	State        string
	BodyHash     string
	LastScore    int
	LastPriority string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// marshalJSON is a helper to marshal objects to JSON bytes.
func marshalJSON(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

// unmarshalJSON is a helper to unmarshal JSON bytes to objects.
func unmarshalJSON(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}

// UpsertFeedback stores or updates a feedback record.
// If a manual record exists for the same fingerprint, it is not overwritten by a github_label record.
func (s *Store) UpsertFeedback(ctx context.Context, record interface{}) error {
	fr, ok := record.(*FeedbackRecord)
	if !ok {
		return fmt.Errorf("invalid feedback record type")
	}

	// Check if a manual record already exists
	query := `
		SELECT source FROM finding_feedback
		WHERE repo = $1 AND fingerprint = $2
	`
	var existingSource string
	err := s.pool.QueryRow(ctx, query, fr.Repo, fr.Fingerprint).Scan(&existingSource)
	if err == nil && existingSource == "manual" && fr.Source == "github_label" {
		// Don't overwrite manual records with github_label
		return nil
	}
	if err != nil && err.Error() != "no rows in result set" {
		return fmt.Errorf("error checking existing feedback: %w", err)
	}

	upsertQuery := `
		INSERT INTO finding_feedback (repo, fingerprint, verdict, source, issue_number, cve, cwe, file_hint, priority_hint, note, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (repo, fingerprint) DO UPDATE SET
			verdict = EXCLUDED.verdict,
			source = EXCLUDED.source,
			issue_number = EXCLUDED.issue_number,
			cve = EXCLUDED.cve,
			cwe = EXCLUDED.cwe,
			file_hint = EXCLUDED.file_hint,
			priority_hint = EXCLUDED.priority_hint,
			note = EXCLUDED.note,
			updated_at = now()
	`
	_, err = s.pool.Exec(ctx, upsertQuery,
		fr.Repo, fr.Fingerprint, fr.Verdict, fr.Source, fr.IssueNumber,
		fr.CVE, fr.CWE, fr.FileHint, fr.PriorityHint, fr.Note,
		time.Now().UTC(), time.Now().UTC(),
	)
	return err
}

// GetFeedback retrieves a feedback record by repo and fingerprint.
func (s *Store) GetFeedback(ctx context.Context, repo, fingerprint string) (interface{}, error) {
	query := `
		SELECT repo, fingerprint, verdict, source, issue_number, cve, cwe, file_hint, priority_hint, note, created_at, updated_at
		FROM finding_feedback
		WHERE repo = $1 AND fingerprint = $2
	`
	var record FeedbackRecord
	err := s.pool.QueryRow(ctx, query, repo, fingerprint).Scan(
		&record.Repo, &record.Fingerprint, &record.Verdict, &record.Source, &record.IssueNumber,
		&record.CVE, &record.CWE, &record.FileHint, &record.PriorityHint, &record.Note,
		&record.CreatedAt, &record.UpdatedAt,
	)
	if err != nil {
		if err.Error() == "no rows in result set" {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query feedback: %w", err)
	}
	return &record, nil
}

// ListFeedback retrieves feedback records for a repo, newest first, up to limit.
func (s *Store) ListFeedback(ctx context.Context, repo string, limit int) (interface{}, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `
		SELECT repo, fingerprint, verdict, source, issue_number, cve, cwe, file_hint, priority_hint, note, created_at, updated_at
		FROM finding_feedback
		WHERE repo = $1
		ORDER BY updated_at DESC
		LIMIT $2
	`
	rows, err := s.pool.Query(ctx, query, repo, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query feedback: %w", err)
	}
	defer rows.Close()

	var records []*FeedbackRecord
	for rows.Next() {
		var record FeedbackRecord
		if err := rows.Scan(
			&record.Repo, &record.Fingerprint, &record.Verdict, &record.Source, &record.IssueNumber,
			&record.CVE, &record.CWE, &record.FileHint, &record.PriorityHint, &record.Note,
			&record.CreatedAt, &record.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan feedback row: %w", err)
		}
		records = append(records, &record)
	}

	return records, rows.Err()
}

// DeleteManualFeedback removes a manual feedback record.
func (s *Store) DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error {
	query := `
		DELETE FROM finding_feedback
		WHERE repo = $1 AND fingerprint = $2 AND source = 'manual'
	`
	_, err := s.pool.Exec(ctx, query, repo, fingerprint)
	return err
}

// DeleteGithubFeedbackNotIn removes all github_label feedback records for a repo
// whose fingerprint is not in the provided list.
func (s *Store) DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error {
	if len(fingerprints) == 0 {
		// Delete all github_label feedback for this repo
		query := `
			DELETE FROM finding_feedback
			WHERE repo = $1 AND source = 'github_label'
		`
		_, err := s.pool.Exec(ctx, query, repo)
		return err
	}

	query := `
		DELETE FROM finding_feedback
		WHERE repo = $1 AND source = 'github_label' AND fingerprint NOT IN (SELECT * FROM UNNEST($2::TEXT[]))
	`
	_, err := s.pool.Exec(ctx, query, repo, fingerprints)
	return err
}

// FeedbackRecord represents a stored feedback record.
type FeedbackRecord struct {
	Repo         string
	Fingerprint  string
	Verdict      string
	Source       string
	IssueNumber  int
	CVE          string
	CWE          string
	FileHint     string
	PriorityHint string
	Note         string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}
