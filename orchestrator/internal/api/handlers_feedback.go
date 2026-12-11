package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/2CHILON/vulntriage/orchestrator/internal/dedupe"
	"github.com/2CHILON/vulntriage/orchestrator/internal/feedback"
	"github.com/2CHILON/vulntriage/orchestrator/internal/issues"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
)

// FeedbackHandler wraps feedback service for HTTP handlers.
type FeedbackHandler struct {
	store            dedupe.FindingStore
	feedbackService  *feedback.Service
	writeDeadlineExt time.Duration
}

// NewFeedbackHandler creates a new FeedbackHandler.
func NewFeedbackHandler(store dedupe.FindingStore, feedbackService *feedback.Service, writeDeadlineExt time.Duration) *FeedbackHandler {
	return &FeedbackHandler{
		store:            store,
		feedbackService:  feedbackService,
		writeDeadlineExt: writeDeadlineExt,
	}
}

// RecordRequest is the request body for POST /api/v1/feedback.
type RecordRequest struct {
	ScanID    string `json:"scan_id"`
	FindingID string `json:"finding_id"`
	Verdict   string `json:"verdict"`
	Note      string `json:"note"`
}

// HandleRecordFeedback handles POST /api/v1/feedback.
func (fh *FeedbackHandler) HandleRecordFeedback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Cap request body size to 8 KiB.
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Request body too large", http.StatusBadRequest)
		return
	}

	var req RecordRequest
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid JSON: %v", err), http.StatusBadRequest)
		return
	}

	// Validate verdict.
	if req.Verdict != feedback.VerdictFalsePositive && req.Verdict != feedback.VerdictConfirmed {
		http.Error(w, fmt.Sprintf("Invalid verdict: %s", req.Verdict), http.StatusBadRequest)
		return
	}

	// Validate note length.
	if len(req.Note) > 300 {
		http.Error(w, "Note exceeds 300 characters", http.StatusBadRequest)
		return
	}

	// Check if scan exists.
	scanExists, err := fh.store.ScanExists(r.Context(), req.ScanID)
	if err != nil || !scanExists {
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	// Check if finding exists and is canonical.
	finding, err := fh.store.GetFinding(r.Context(), req.FindingID)
	if err != nil || finding == nil {
		http.Error(w, "Finding not found", http.StatusNotFound)
		return
	}

	if !finding.IsCanonical {
		http.Error(w, "Finding is not canonical", http.StatusConflict)
		return
	}

	// The same fingerprint the issue service computes for this finding.
	fp, fpOK := fh.fingerprintFor(r.Context(), req.ScanID, finding.ID)
	if !fpOK {
		http.Error(w, "could not compute fingerprint", http.StatusInternalServerError)
		return
	}
	// Extract hints from canonical finding.
	cve := finding.CVE
	cwe := finding.CWE
	fileHint := finding.File
	if len(fileHint) > 60 {
		fileHint = fileHint[:60]
	}

	// Record the feedback.
	record, err := fh.feedbackService.Record(r.Context(), fp, req.Verdict, req.Note, cve, cwe, fileHint, "")
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to record feedback: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(record)
}

// HandleListFeedback handles GET /api/v1/feedback.
func (fh *FeedbackHandler) HandleListFeedback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse limit query parameter.
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
		if limit > 500 {
			limit = 500
		}
	}

	records, err := fh.feedbackService.List(r.Context(), limit)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to list feedback: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(records)
}

// HandleDeleteFeedback handles DELETE /api/v1/feedback/{fingerprint}.
func (fh *FeedbackHandler) HandleDeleteFeedback(w http.ResponseWriter, r *http.Request, fingerprint string) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check if the feedback record exists and is manual.
	repo := os.Getenv("GITHUB_REPO")
	record, err := fh.store.GetFeedback(r.Context(), repo, fingerprint)
	if err != nil || record == nil {
		http.Error(w, "Feedback not found", http.StatusNotFound)
		return
	}

	// Cast to *feedback.Record and check if from manual source.
	fbRecord, ok := record.(*feedback.Record)
	if !ok {
		http.Error(w, "Invalid feedback record", http.StatusInternalServerError)
		return
	}
	if fbRecord.Source != feedback.SourceManual {
		http.Error(w, "Cannot delete github-managed feedback", http.StatusConflict)
		return
	}

	// Delete the feedback.
	if err := fh.feedbackService.Delete(r.Context(), fingerprint); err != nil {
		if strings.Contains(err.Error(), "cannot delete") {
			http.Error(w, err.Error(), http.StatusConflict)
		} else {
			http.Error(w, fmt.Sprintf("Failed to delete feedback: %v", err), http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// HandleSyncFeedback handles POST /api/v1/feedback/sync.
func (fh *FeedbackHandler) HandleSyncFeedback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extend the HTTP write deadline for this slow request (the server default is 10s).
	if fh.writeDeadlineExt > 0 {
		ctrl := http.NewResponseController(w)
		if err := ctrl.SetWriteDeadline(time.Now().Add(fh.writeDeadlineExt)); err != nil {
			log.Printf("warning: failed to extend write deadline: %v (continuing anyway)", err)
		}
	}

	// Check if GitHub is configured.
	repo := os.Getenv("GITHUB_REPO")
	token := os.Getenv("GITHUB_TOKEN")
	if repo == "" || token == "" {
		http.Error(w, "GitHub not configured", http.StatusServiceUnavailable)
		return
	}

	// Run sync.
	result := fh.feedbackService.Sync(r.Context())

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(result)
}

// computeFingerprint computes a stable fingerprint for a finding.
// This is a placeholder; it should be imported from the issues package.
func computeFingerprint(finding interface{}) string {
	// Placeholder: in production, import from issues.FingerprintWithOrdinal
	// For now, return a dummy value that tests can override.
	return "0000000000000000"
}

// Route dispatches /api/v1/feedback requests to the matching handler.
func (fh *FeedbackHandler) Route(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/feedback"), "/")

	switch {
	case rest == "":
		switch r.Method {
		case http.MethodGet:
			fh.HandleListFeedback(w, r)
		case http.MethodPost:
			fh.HandleRecordFeedback(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	case rest == "sync":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fh.HandleSyncFeedback(w, r)
	case !strings.Contains(rest, "/"):
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fh.HandleDeleteFeedback(w, r, rest)
	default:
		http.NotFound(w, r)
	}
}

// fingerprintFor computes the fingerprint of a canonical finding using every
// canonical finding of its scan, exactly as the issue service does.
func (fh *FeedbackHandler) fingerprintFor(ctx context.Context, scanID, findingID string) (string, bool) {
	all, err := fh.store.ListAllFindingsByScan(ctx, scanID)
	if err != nil {
		return "", false
	}
	var canonical []*model.Finding
	for i := range all {
		if all[i].IsCanonical {
			canonical = append(canonical, &all[i])
		}
	}
	fp, ok := issues.FingerprintsForFindings(canonical)[findingID]
	return fp, ok
}