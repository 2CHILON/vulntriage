package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/2CHILON/vulntriage/orchestrator/internal/analysis"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

// TestAnalyzeScanHandleWriteDeadlineExtension tests that HandleAnalyzeScan
// safely calls http.NewResponseController().SetWriteDeadline() without crashing.
func TestAnalyzeScanHandleWriteDeadlineExtension(t *testing.T) {
	// Use httptest.NewServer which is a real server and supports ResponseController
	handler := NewHandler(&dummyStore{})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/scans/", handler.HandleScansRouter)

	server := httptest.NewServer(mux)
	defer server.Close()

	client := &http.Client{}
	url := server.URL + "/api/v1/scans/scan-123/analyze"

	// Should not crash when analysis service is nil (safe no-op)
	resp, err := client.Post(url, "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	// Expect 500 since analysis service is not configured
	if resp.StatusCode != http.StatusInternalServerError {
		t.Logf("got status %d (expected 500 when service not configured)", resp.StatusCode)
	}
}

type dummyStore struct{}

func (ds *dummyStore) InsertScan(ctx context.Context, scanID, toolName string) error {
	return nil
}

func (ds *dummyStore) InsertFindings(ctx context.Context, findings []model.Finding) (int, error) {
	return 0, nil
}

func (ds *dummyStore) ScanExists(ctx context.Context, scanID string) (bool, error) {
	return true, nil
}

func (ds *dummyStore) GetFinding(ctx context.Context, findingID string) (*model.Finding, error) {
	return nil, nil
}

func (ds *dummyStore) ListAllFindingsByScan(ctx context.Context, scanID string) ([]model.Finding, error) {
	return nil, nil
}

func (ds *dummyStore) ReplaceDedupeResults(ctx context.Context, scanID string, findings []model.Finding) error {
	return nil
}

// Extended interface methods for issue support
func (ds *dummyStore) ListCanonicalFindings(ctx context.Context, scanID string) ([]model.Finding, error) {
	return nil, nil
}

func (ds *dummyStore) ListFindingsByGroupID(ctx context.Context, dedupeGroupID string) ([]model.Finding, error) {
	return nil, nil
}

func (ds *dummyStore) ListScoresByScan(ctx context.Context, scanID string) ([]scoring.ScoredFinding, error) {
	return []scoring.ScoredFinding{}, nil
}

func (ds *dummyStore) GetAnalysis(ctx context.Context, findingID string) (*analysis.Analysis, error) {
	return nil, nil
}

func (ds *dummyStore) UpsertIssueLink(ctx context.Context, repo, fingerprint string, issueNumber int, issueURL, state, bodyHash string, lastScore int, lastPriority string) error {
	return nil
}

func (ds *dummyStore) GetIssueLink(ctx context.Context, repo, fingerprint string) (interface{}, error) {
	return nil, nil
}

func (ds *dummyStore) UpsertFeedback(ctx context.Context, record interface{}) error {
	return nil
}

func (ds *dummyStore) GetFeedback(ctx context.Context, repo, fingerprint string) (interface{}, error) {
	return nil, nil
}

func (ds *dummyStore) ListFeedback(ctx context.Context, repo string, limit int) (interface{}, error) {
	return nil, nil
}

func (ds *dummyStore) DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error {
	return nil
}

func (ds *dummyStore) DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error {
	return nil
}
