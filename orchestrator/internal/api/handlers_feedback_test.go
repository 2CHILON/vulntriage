package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/2CHILON/vulntriage/orchestrator/internal/feedback"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
)

// feedbackStoreAdapter adapts FakeStore to feedback.Store interface.
type feedbackStoreAdapter struct {
	*FakeStore
}

// UpsertFeedback implements feedback.Store.
func (a *feedbackStoreAdapter) UpsertFeedback(ctx context.Context, record *feedback.Record) error {
	return a.FakeStore.UpsertFeedback(ctx, record)
}

// GetFeedback implements feedback.Store.
func (a *feedbackStoreAdapter) GetFeedback(ctx context.Context, repo, fingerprint string) (*feedback.Record, error) {
	result, err := a.FakeStore.GetFeedback(ctx, repo, fingerprint)
	if err != nil || result == nil {
		return nil, err
	}
	if fr, ok := result.(*feedback.Record); ok {
		return fr, nil
	}
	return nil, nil
}

// ListFeedback implements feedback.Store.
func (a *feedbackStoreAdapter) ListFeedback(ctx context.Context, repo string, limit int) ([]*feedback.Record, error) {
	result, err := a.FakeStore.ListFeedback(ctx, repo, limit)
	if err != nil || result == nil {
		return nil, err
	}
	if records, ok := result.([]*feedback.Record); ok {
		return records, nil
	}
	return nil, nil
}

// newFeedbackStoreAdapter creates a feedback.Store adapter from a FakeStore.
func newFeedbackStoreAdapter(fs *FakeStore) feedback.Store {
	return &feedbackStoreAdapter{fs}
}

// TestHandleRecordFeedbackSuccess tests successful feedback recording.
func TestHandleRecordFeedbackSuccess(t *testing.T) {
	store := NewFakeStore()
	store.InsertScan(context.Background(), "scan1", "trivy")

	finding := model.Finding{
		ID:          "finding1",
		ScanID:      "scan1",
		IsCanonical: true,
		CVE:         "CVE-2024-1234",
		File:        "src/app.js",
	}
	store.InsertFindings(context.Background(), []model.Finding{finding})

	fbService := feedback.NewService(newFeedbackStoreAdapter(store), nil, "owner/repo", "false-positive", "confirmed", 5)
	handler := NewFeedbackHandler(store, fbService, 30*time.Second)

	body := RecordRequest{
		ScanID:    "scan1",
		FindingID: "finding1",
		Verdict:   feedback.VerdictFalsePositive,
		Note:      "Test file",
	}
	bodyJSON, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(bodyJSON))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackBadVerdictVerdict tests invalid verdict (400).
func TestHandleRecordFeedbackBadVerdict(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	body := RecordRequest{
		ScanID:    "scan1",
		FindingID: "finding1",
		Verdict:   "invalid_verdict",
		Note:      "Test",
	}
	bodyJSON, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(bodyJSON))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for bad verdict, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackNoteTooLong tests note exceeding 300 characters (400).
func TestHandleRecordFeedbackNoteTooLong(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	longNote := string(make([]byte, 301))
	for i := range longNote {
		longNote = longNote[:i] + "x" + longNote[i+1:]
	}

	body := RecordRequest{
		ScanID:    "scan1",
		FindingID: "finding1",
		Verdict:   feedback.VerdictFalsePositive,
		Note:      longNote,
	}
	bodyJSON, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(bodyJSON))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for long note, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackUnknownField tests unknown field in JSON (400).
func TestHandleRecordFeedbackUnknownField(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	bodyStr := `{"scan_id":"scan1","finding_id":"finding1","verdict":"false_positive","unknown_field":"value"}`

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader([]byte(bodyStr)))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for unknown field, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackScanNotFound tests missing scan (404).
func TestHandleRecordFeedbackScanNotFound(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	body := RecordRequest{
		ScanID:    "nonexistent",
		FindingID: "finding1",
		Verdict:   feedback.VerdictFalsePositive,
		Note:      "Test",
	}
	bodyJSON, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(bodyJSON))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected 404 for missing scan, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackFindingNotFound tests missing finding (404).
func TestHandleRecordFeedbackFindingNotFound(t *testing.T) {
	store := NewFakeStore()
	store.InsertScan(context.Background(), "scan1", "trivy")

	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	body := RecordRequest{
		ScanID:    "scan1",
		FindingID: "nonexistent",
		Verdict:   feedback.VerdictFalsePositive,
		Note:      "Test",
	}
	bodyJSON, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(bodyJSON))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected 404 for missing finding, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackNotCanonical tests non-canonical finding (409).
func TestHandleRecordFeedbackNotCanonical(t *testing.T) {
	store := NewFakeStore()
	store.InsertScan(context.Background(), "scan1", "trivy")

	finding := model.Finding{
		ID:          "finding1",
		ScanID:      "scan1",
		IsCanonical: false,
	}
	store.InsertFindings(context.Background(), []model.Finding{finding})

	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	body := RecordRequest{
		ScanID:    "scan1",
		FindingID: "finding1",
		Verdict:   feedback.VerdictFalsePositive,
		Note:      "Test",
	}
	bodyJSON, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(bodyJSON))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusConflict {
		t.Errorf("Expected 409 for non-canonical finding, got %d", w.Code)
	}
}

// TestHandleListFeedback tests listing feedback records.
func TestHandleListFeedback(t *testing.T) {
	store := NewFakeStore()
	fbService := feedback.NewService(newFeedbackStoreAdapter(store), nil, "owner/repo", "false-positive", "confirmed", 5)
	handler := NewFeedbackHandler(store, fbService, 30*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/feedback?limit=50", nil)
	w := httptest.NewRecorder()

	handler.HandleListFeedback(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}

	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Expected application/json, got %s", ct)
	}
}

// TestHandleDeleteFeedbackSuccess tests successful deletion of manual feedback.
func TestHandleDeleteFeedbackSuccess(t *testing.T) {
	t.Setenv("GITHUB_REPO", "owner/repo")

	store := NewFakeStore()
	fbService := feedback.NewService(newFeedbackStoreAdapter(store), nil, "owner/repo", "false-positive", "confirmed", 5)
	handler := NewFeedbackHandler(store, fbService, 30*time.Second)

	// Record manual feedback.
	fbService.Record(context.Background(), "abc123def456", feedback.VerdictFalsePositive, "Test", "", "", "", "")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/feedback/abc123def456", nil)
	w := httptest.NewRecorder()

	handler.HandleDeleteFeedback(w, req, "abc123def456")

	if w.Code != http.StatusNoContent {
		t.Errorf("Expected 204 for delete, got %d", w.Code)
	}
}

// TestHandleDeleteFeedbackNotFound tests delete of nonexistent record (404).
func TestHandleDeleteFeedbackNotFound(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/feedback/nonexistent", nil)
	w := httptest.NewRecorder()

	handler.HandleDeleteFeedback(w, req, "nonexistent")

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected 404 for missing feedback, got %d", w.Code)
	}
}

// TestHandleDeleteFeedbackGitHubManaged tests delete of github-managed record (409).
func TestHandleDeleteFeedbackGitHubManaged(t *testing.T) {
	t.Setenv("GITHUB_REPO", "owner/repo")

	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	// Insert a GitHub-managed record directly into the store.
	githubRecord := &feedback.Record{
		Repo:        "owner/repo",
		Fingerprint: "fedcba9876543210",
		Verdict:     feedback.VerdictFalsePositive,
		Source:      feedback.SourceGitHubLabel,
		IssueNumber: 1,
	}
	store.UpsertFeedback(context.Background(), githubRecord)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/feedback/fedcba9876543210", nil)
	w := httptest.NewRecorder()

	handler.HandleDeleteFeedback(w, req, "fedcba9876543210")

	if w.Code != http.StatusConflict {
		t.Errorf("Expected 409 for github-managed feedback, got %d", w.Code)
	}
}

// TestHandleSyncFeedbackNoGitHubConfig tests sync without GitHub config (503).
func TestHandleSyncFeedbackNoGitHubConfig(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	// Ensure GITHUB_REPO and GITHUB_TOKEN are not set (they won't be in test)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback/sync", nil)
	w := httptest.NewRecorder()

	handler.HandleSyncFeedback(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected 503 when GitHub not configured, got %d", w.Code)
	}
}

// TestHandleSyncFeedbackBadRequest tests sync with oversized body (400).
func TestHandleSyncFeedbackOversizedBody(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	// Create a body larger than 8 KiB.
	largeBody := make([]byte, 8193)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", bytes.NewReader(largeBody))
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for oversized body, got %d", w.Code)
	}
}

// TestHandleRecordFeedbackMethodNotAllowed tests wrong HTTP method.
func TestHandleRecordFeedbackMethodNotAllowed(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/feedback", nil)
	w := httptest.NewRecorder()

	handler.HandleRecordFeedback(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected 405 for wrong method, got %d", w.Code)
	}
}

// TestHandleListFeedbackMethodNotAllowed tests wrong HTTP method on GET endpoint.
func TestHandleListFeedbackMethodNotAllowed(t *testing.T) {
	store := NewFakeStore()
	handler := NewFeedbackHandler(store, nil, 30*time.Second)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/feedback", nil)
	w := httptest.NewRecorder()

	handler.HandleListFeedback(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected 405 for wrong method on list, got %d", w.Code)
	}
}
