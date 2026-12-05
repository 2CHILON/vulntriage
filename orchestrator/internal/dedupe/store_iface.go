package dedupe

import (
	"context"

	"github.com/2CHILON/vulntriage/orchestrator/internal/analysis"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

// FindingStore defines the minimal Store interface that handlers and DedupeScan need.
// This avoids import cycles and allows testing with a fake Store.
type FindingStore interface {
	// ScanExists checks if a scan record exists for the given scanID.
	ScanExists(ctx context.Context, scanID string) (bool, error)
	// InsertScan inserts a scan record. Idempotent (ON CONFLICT DO NOTHING).
	InsertScan(ctx context.Context, scanID string, toolName string) error
	// InsertFindings inserts multiple findings. Returns count actually inserted.
	// ON CONFLICT (id) DO NOTHING: existing IDs are skipped, not counted.
	InsertFindings(ctx context.Context, findings []model.Finding) (int, error)
	// ListAllFindingsByScan retrieves all findings for a scan.
	ListAllFindingsByScan(ctx context.Context, scanID string) ([]model.Finding, error)
	// GetFinding retrieves a single finding by ID.
	GetFinding(ctx context.Context, findingID string) (*model.Finding, error)
	// ReplaceDedupeResults atomically updates all dedupe metadata and groups for a scan.
	ReplaceDedupeResults(ctx context.Context, scanID string, findings []model.Finding) error
	// ListCanonicalFindings retrieves canonical findings for a scan.
	ListCanonicalFindings(ctx context.Context, scanID string) ([]model.Finding, error)
	// ListScoresByScan retrieves scores for a scan.
	ListScoresByScan(ctx context.Context, scanID string) ([]scoring.ScoredFinding, error)
	// GetAnalysis retrieves analysis for a finding.
	GetAnalysis(ctx context.Context, findingID string) (*analysis.Analysis, error)
	// ListFindingsByGroupID retrieves findings in a dedupe group.
	ListFindingsByGroupID(ctx context.Context, dedupeGroupID string) ([]model.Finding, error)
	// UpsertIssueLink stores or updates a GitHub issue link.
	UpsertIssueLink(ctx context.Context, repo, fingerprint string, issueNumber int, issueURL, state, bodyHash string, lastScore int, lastPriority string) error
	// GetIssueLink retrieves a stored issue link.
	GetIssueLink(ctx context.Context, repo, fingerprint string) (interface{}, error)
	// UpsertFeedback stores or updates a feedback record (manual or github_label source).
	// If a manual record exists for the same fingerprint, it is not overwritten by a github_label record.
	UpsertFeedback(ctx context.Context, record interface{}) error
	// GetFeedback retrieves a feedback record by repo and fingerprint.
	GetFeedback(ctx context.Context, repo, fingerprint string) (interface{}, error)
	// ListFeedback retrieves feedback records for a repo, newest first, up to limit.
	ListFeedback(ctx context.Context, repo string, limit int) (interface{}, error)
	// DeleteManualFeedback removes a manual feedback record (not github_label).
	DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error
	// DeleteGithubFeedbackNotIn removes all github_label feedback records for a repo
	// whose fingerprint is not in the provided list.
	DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error
}

// DedupeStats holds statistics from a DedupeScan operation.
type DedupeStats struct {
	TotalFindings     int
	GroupsCreated     int
	CanonicalFindings int
	DuplicatesRemoved int
}

// DedupeScan loads all findings for a scan, runs the deduplication engine,
// and writes the dedupe results back in one transaction. Safe to call repeatedly.
func DedupeScan(ctx context.Context, store FindingStore, scanID string) (*DedupeStats, error) {
	// Load all findings for this scan
	findings, err := store.ListAllFindingsByScan(ctx, scanID)
	if err != nil {
		return nil, err
	}

	if len(findings) == 0 {
		return &DedupeStats{}, nil
	}

	// Run deduplication
	deduplicator := NewDefaultDeduplicator()
	findingPtrs := make([]*model.Finding, len(findings))
	for i := range findings {
		findingPtrs[i] = &findings[i]
	}
	groups := deduplicator.Dedup(findingPtrs)
	deduplicator.Mark(findingPtrs, groups)

	// Write results back atomically
	if err := store.ReplaceDedupeResults(ctx, scanID, findings); err != nil {
		return nil, err
	}

	// Compute stats
	stats := GetStats(groups)
	return &DedupeStats{
		TotalFindings:     stats.TotalFindings,
		GroupsCreated:     stats.GroupsCreated,
		CanonicalFindings: stats.CanonicalFindings,
		DuplicatesRemoved: stats.DuplicatesRemoved,
	}, nil
}
