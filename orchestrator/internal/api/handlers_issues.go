package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/2CHILON/vulntriage/orchestrator/internal/github"
	"github.com/2CHILON/vulntriage/orchestrator/internal/issues"
)

// HandleIssuesScan handles POST /api/v1/scans/{id}/issues
func (h *Handler) HandleIssuesScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract scan_id from path
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/scans/"), "/")
	if len(parts) < 2 || parts[1] != "issues" {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	scanID := parts[0]

	// Parse query parameters
	dryRunStr := r.URL.Query().Get("dry_run")
	dryRun := true // default true
	if dryRunStr != "" {
		dryRun = dryRunStr != "false"
	}

	preview := r.URL.Query().Get("preview") == "true"

	// Check if scan exists
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	exists, err := h.store.ScanExists(ctx, scanID)
	if err != nil {
		log.Printf("failed to check scan existence: %v", err)
		http.Error(w, "failed to check scan", http.StatusInternalServerError)
		return
	}
	if !exists {
		http.Error(w, "scan not found", http.StatusNotFound)
		return
	}

	// Get configuration from environment
	githubRepo := os.Getenv("GITHUB_REPO")
	githubToken := os.Getenv("GITHUB_TOKEN")
	githubAPIURL := os.Getenv("GITHUB_API_URL")
	enableWrites := os.Getenv("GITHUB_ENABLE_WRITES") == "true"

	// If real writes requested but not enabled, return 403
	if !dryRun && !enableWrites {
		http.Error(w, "real writes not enabled; set GITHUB_ENABLE_WRITES=true", http.StatusForbidden)
		return
	}

	// If real writes, check that credentials are set
	if !dryRun && (githubRepo == "" || githubToken == "") {
		http.Error(w, "GITHUB_REPO and GITHUB_TOKEN required for real writes", http.StatusServiceUnavailable)
		return
	}

	// Validate repo and API URL
	if githubRepo != "" {
		if err := github.ValidateRepo(githubRepo); err != nil {
			http.Error(w, fmt.Sprintf("invalid GITHUB_REPO: %v", err), http.StatusBadRequest)
			return
		}
	}

	if githubAPIURL != "" {
		if err := github.ValidateAPIURL(githubAPIURL); err != nil {
			http.Error(w, fmt.Sprintf("invalid GITHUB_API_URL: %v", err), http.StatusBadRequest)
			return
		}
	}

	// Parse timeout
	timeoutSecs := 15
	if ts := os.Getenv("GITHUB_TIMEOUT_SECONDS"); ts != "" {
		if t, err := strconv.Atoi(ts); err == nil && t > 0 {
			timeoutSecs = t
		}
	}

	// Parse delay
	delayMs := 1000
	if dm := os.Getenv("GITHUB_CREATE_DELAY_MS"); dm != "" {
		if d, err := strconv.Atoi(dm); err == nil && d >= 0 {
			delayMs = d
		}
	}

	// Parse min score
	minScore := 60
	if ms := os.Getenv("GITHUB_MIN_SCORE"); ms != "" {
		if m, err := strconv.Atoi(ms); err == nil && m >= 0 {
			minScore = m
		}
	}

	// Parse max issues
	maxIssues := 10
	if mi := os.Getenv("GITHUB_MAX_ISSUES_PER_RUN"); mi != "" {
		if m, err := strconv.Atoi(mi); err == nil && m > 0 {
			maxIssues = m
		}
	}

	// Parse labels
	labelsStr := os.Getenv("GITHUB_LABELS")
	if labelsStr == "" {
		labelsStr = "vulntriage,security"
	}
	labels := strings.Split(labelsStr, ",")
	for i := range labels {
		labels[i] = strings.TrimSpace(labels[i])
	}

	// Parse reopen closed
	reopenClosed := os.Getenv("GITHUB_REOPEN_CLOSED") == "true"

	// Create GitHub client
	timeoutDuration := time.Duration(timeoutSecs) * time.Second
	ghClient := github.NewClient(githubAPIURL, githubToken, timeoutDuration)

	// Extend write deadline
	ctrl := http.NewResponseController(w)
	estimatedDuration := time.Duration(maxIssues*(delayMs+timeoutSecs*1000)) * time.Millisecond
	estimatedDuration += 5 * timeoutDuration
	estimatedDuration += 15 * time.Second
	if err := ctrl.SetWriteDeadline(time.Now().Add(estimatedDuration)); err != nil {
		log.Printf("warning: failed to extend write deadline: %v (continuing anyway)", err)
	}

	// Create issues service
	issuesSvc := issues.NewService(h.store, ghClient, githubRepo)

	// Run the scan
	scanCtx, scanCancel := context.WithTimeout(context.Background(), estimatedDuration)
	defer scanCancel()

	opts := issues.Options{
		DryRun:        dryRun,
		MinScore:      minScore,
		MaxIssues:     maxIssues,
		ReopenClosed:  reopenClosed,
		Preview:       preview,
		Labels:        labels,
		CreateDelayMs: delayMs,
	}

	summary, err := issuesSvc.IssueScan(scanCtx, scanID, opts)
	if err != nil {
		if strings.Contains(err.Error(), "no scores found") {
			http.Error(w, "no scores found; run /score first", http.StatusConflict)
			return
		}
		if strings.Contains(err.Error(), "is public") {
			http.Error(w, "repository is public; VulnTriage only writes issues to private repositories", http.StatusConflict)
			return
		}
		log.Printf("issues scan failed: %v", err)
		http.Error(w, "issues scan failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(summary)
}
