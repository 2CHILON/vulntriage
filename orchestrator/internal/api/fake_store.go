package api

import (
	"context"
	"sync"

	"github.com/2CHILON/vulntriage/orchestrator/internal/analysis"
	"github.com/2CHILON/vulntriage/orchestrator/internal/feedback"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

// FakeStore is an in-memory mock implementation of FindingStore for testing.
type FakeStore struct {
	mu       sync.Mutex
	scans    map[string]bool                  // scanID -> exists
	findings map[string][]model.Finding       // scanID -> findings
	seenIDs  map[string]bool                  // finding ID -> exists (for ON CONFLICT DO NOTHING)
	analyses map[string]*analysis.Analysis    // findingID -> analysis
	scores   map[string][]scoring.StoredScore // scanID -> scores
	feedback map[string]interface{}           // repo#fingerprint -> *feedback.Record
}

// NewFakeStore creates a new FakeStore.
func NewFakeStore() *FakeStore {
	return &FakeStore{
		scans:    make(map[string]bool),
		findings: make(map[string][]model.Finding),
		seenIDs:  make(map[string]bool),
		analyses: make(map[string]*analysis.Analysis),
		scores:   make(map[string][]scoring.StoredScore),
		feedback: make(map[string]interface{}),
	}
}

// InsertScan adds a scan record.
func (fs *FakeStore) InsertScan(ctx context.Context, scanID, toolName string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.scans[scanID] = true
	if fs.findings[scanID] == nil {
		fs.findings[scanID] = []model.Finding{}
	}
	return nil
}

// InsertFindings stores findings, skipping duplicates (ON CONFLICT DO NOTHING).
// Returns the number of rows actually inserted.
func (fs *FakeStore) InsertFindings(ctx context.Context, findings []model.Finding) (int, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	inserted := 0
	for _, f := range findings {
		// ON CONFLICT DO NOTHING: skip if ID already exists
		if fs.seenIDs[f.ID] {
			continue
		}
		fs.seenIDs[f.ID] = true
		if fs.findings[f.ScanID] == nil {
			fs.findings[f.ScanID] = []model.Finding{}
		}
		fs.findings[f.ScanID] = append(fs.findings[f.ScanID], f)
		inserted++
	}
	return inserted, nil
}

// ListAllFindingsByScan retrieves all findings for a scan.
func (fs *FakeStore) ListAllFindingsByScan(ctx context.Context, scanID string) ([]model.Finding, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.findings[scanID], nil
}

// ReplaceDedupeResults clears and replaces the dedupe results for a scan in one operation.
func (fs *FakeStore) ReplaceDedupeResults(ctx context.Context, scanID string, dedupedFindings []model.Finding) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.findings[scanID] = dedupedFindings
	return nil
}

// ScanExists checks if a scan exists.
func (fs *FakeStore) ScanExists(ctx context.Context, scanID string) (bool, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.scans[scanID], nil
}

// GetFinding retrieves a single finding by ID.
func (fs *FakeStore) GetFinding(ctx context.Context, findingID string) (*model.Finding, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	for _, findings := range fs.findings {
		for i := range findings {
			if findings[i].ID == findingID {
				return &findings[i], nil
			}
		}
	}
	return nil, nil // Not found
}

// ListCanonicalFindings retrieves canonical findings for a scan.
func (fs *FakeStore) ListCanonicalFindings(ctx context.Context, scanID string) ([]model.Finding, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	var canonical []model.Finding
	for _, f := range fs.findings[scanID] {
		if f.IsCanonical {
			canonical = append(canonical, f)
		}
	}
	return canonical, nil
}

// UpsertAnalysis stores or updates an analysis.
func (fs *FakeStore) UpsertAnalysis(ctx context.Context, a *analysis.Analysis) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.analyses[a.FindingID] = a
	return nil
}

// GetAnalysis retrieves an analysis by finding ID.
func (fs *FakeStore) GetAnalysis(ctx context.Context, findingID string) (*analysis.Analysis, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.analyses[findingID], nil
}

// ListAnalysesByScan retrieves analyses for a scan (canonical findings only).
func (fs *FakeStore) ListAnalysesByScan(ctx context.Context, scanID string) ([]analysis.Analysis, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	var result []analysis.Analysis
	for _, f := range fs.findings[scanID] {
		if !f.IsCanonical {
			continue
		}
		if a, ok := fs.analyses[f.ID]; ok {
			result = append(result, *a)
		}
	}
	return result, nil
}

// ListScoresByScan retrieves all scores for a scan.
func (fs *FakeStore) ListScoresByScan(ctx context.Context, scanID string) ([]scoring.ScoredFinding, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	scores := fs.scores[scanID]
	findings := fs.findings[scanID]

	// Build a map of finding ID -> finding for quick lookup
	findingMap := make(map[string]model.Finding)
	for _, f := range findings {
		findingMap[f.ID] = f
	}

	var result []scoring.ScoredFinding
	for _, score := range scores {
		f, ok := findingMap[score.FindingID]
		if !ok {
			continue
		}

		result = append(result, scoring.ScoredFinding{
			FindingID:  score.FindingID,
			ScanID:     score.ScanID,
			Score:      score.Score,
			Priority:   score.Priority,
			Severity:   f.Severity,
			Source:     f.Source,
			File:       f.File,
			Line:       f.Line,
			CVE:        f.CVE,
			CWE:        f.CWE,
			Breakdown:  score.Breakdown,
			ComputedAt: "",
		})
	}

	return result, nil
}

// ReplaceScores replaces all scores for a scan.
func (fs *FakeStore) ReplaceScores(ctx context.Context, scanID string, scores []scoring.StoredScore) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	fs.scores[scanID] = scores
	return nil
}

// ListFindingsByGroupID retrieves all findings in a dedupe group.
func (fs *FakeStore) ListFindingsByGroupID(ctx context.Context, dedupeGroupID string) ([]model.Finding, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	var result []model.Finding
	for _, findings := range fs.findings {
		for _, f := range findings {
			if f.DedupeGroupID == dedupeGroupID {
				result = append(result, f)
			}
		}
	}
	return result, nil
}

// UpsertIssueLink stores or updates a GitHub issue link (in-memory mock).
func (fs *FakeStore) UpsertIssueLink(ctx context.Context, repo, fingerprint string, issueNumber int, issueURL, state, bodyHash string, lastScore int, lastPriority string) error {
	// In-memory mock doesn't persist; just return nil
	return nil
}

// GetIssueLink retrieves a stored GitHub issue link (in-memory mock returns nil).
func (fs *FakeStore) GetIssueLink(ctx context.Context, repo, fingerprint string) (interface{}, error) {
	// In-memory mock doesn't persist; return nil
	return nil, nil
}

// UpsertFeedback stores or updates a feedback record.
func (fs *FakeStore) UpsertFeedback(ctx context.Context, record interface{}) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	fr, ok := record.(*feedback.Record)
	if !ok {
		return nil // Ignore in mock
	}

	key := fr.Repo + "#" + fr.Fingerprint

	// Check if a manual record exists
	if existing, ok := fs.feedback[key]; ok {
		if existingRec, ok := existing.(*feedback.Record); ok {
			if existingRec.Source == feedback.SourceManual && fr.Source == feedback.SourceGitHubLabel {
				// Don't overwrite manual records with github_label
				return nil
			}
		}
	}

	fs.feedback[key] = fr
	return nil
}

// GetFeedback retrieves a feedback record.
func (fs *FakeStore) GetFeedback(ctx context.Context, repo, fingerprint string) (interface{}, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	key := repo + "#" + fingerprint
	if record, ok := fs.feedback[key]; ok {
		return record, nil
	}
	return nil, nil
}

// ListFeedback retrieves all feedback records for a repo.
func (fs *FakeStore) ListFeedback(ctx context.Context, repo string, limit int) (interface{}, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	var records []*feedback.Record
	for _, val := range fs.feedback {
		if fr, ok := val.(*feedback.Record); ok && fr.Repo == repo {
			records = append(records, fr)
			if len(records) >= limit {
				break
			}
		}
	}
	return records, nil
}

// DeleteManualFeedback removes a manual feedback record.
func (fs *FakeStore) DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	key := repo + "#" + fingerprint
	if record, ok := fs.feedback[key]; ok {
		if fr, ok := record.(*feedback.Record); ok && fr.Source == feedback.SourceManual {
			delete(fs.feedback, key)
		}
	}
	return nil
}

// DeleteGithubFeedbackNotIn removes all github_label feedback records not in the list.
func (fs *FakeStore) DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	keep := make(map[string]bool)
	for _, fp := range fingerprints {
		keep[fp] = true
	}

	toDelete := []string{}
	for key, val := range fs.feedback {
		if fr, ok := val.(*feedback.Record); ok && fr.Repo == repo && fr.Source == feedback.SourceGitHubLabel {
			if !keep[fr.Fingerprint] {
				toDelete = append(toDelete, key)
			}
		}
	}

	for _, key := range toDelete {
		delete(fs.feedback, key)
	}
	return nil
}
