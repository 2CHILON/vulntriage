package feedback

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Store interface defines the feedback storage operations.
type Store interface {
	UpsertFeedback(ctx context.Context, record *Record) error
	GetFeedback(ctx context.Context, repo, fingerprint string) (*Record, error)
	ListFeedback(ctx context.Context, repo string, limit int) ([]*Record, error)
	DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error
	DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error
}

// GitHubClient interface for interacting with GitHub.
type GitHubClient interface {
	ListIssues(ctx context.Context, owner, repo string, labels []string, perPage, maxPages int) ([]*GitHubIssue, error)
}

// GitHubIssue represents a minimal GitHub issue response.
type GitHubIssue struct {
	Number      int
	Title       string
	Body        string
	State       string
	Labels      []*GitHubLabel
	PullRequest bool // true if this is a pull request (has pull_request key)
}

// GitHubLabel represents a GitHub issue label.
type GitHubLabel struct {
	Name string
}

// Service manages feedback records.
type Service struct {
	store          Store
	githubClient   GitHubClient
	fpLabel        string
	confirmedLabel string
	syncMaxPages   int
	repo           string
}

// NewService creates a new feedback service.
func NewService(store Store, githubClient GitHubClient, repo, fpLabel, confirmedLabel string, syncMaxPages int) *Service {
	if fpLabel == "" {
		fpLabel = DefaultFPLabel
	}
	if confirmedLabel == "" {
		confirmedLabel = DefaultConfirmedLabel
	}
	if syncMaxPages <= 0 {
		syncMaxPages = 5
	}
	return &Service{
		store:          store,
		githubClient:   githubClient,
		fpLabel:        strings.ToLower(fpLabel),
		confirmedLabel: strings.ToLower(confirmedLabel),
		syncMaxPages:   syncMaxPages,
		repo:           repo,
	}
}

// Record stores a feedback record (manual source only).
func (s *Service) Record(ctx context.Context, fingerprint, verdict, note string, cve, cwe, fileHint, priorityHint string) (*Record, error) {
	if verdict != VerdictFalsePositive && verdict != VerdictConfirmed {
		return nil, fmt.Errorf("invalid verdict: %s", verdict)
	}

	// Redact and sanitize note
	sanitizedNote := redactAndSanitize(note)
	if len(sanitizedNote) > 300 {
		sanitizedNote = sanitizedNote[:300]
	}

	now := time.Now().UTC().Format(time.RFC3339)
	record := &Record{
		Repo:         s.repo,
		Fingerprint:  fingerprint,
		Verdict:      verdict,
		Source:       SourceManual,
		CVE:          cve,
		CWE:          cwe,
		FileHint:     fileHint,
		PriorityHint: priorityHint,
		Note:         sanitizedNote,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.store.UpsertFeedback(ctx, record); err != nil {
		return nil, err
	}
	return record, nil
}

// Delete removes a manual feedback record.
func (s *Service) Delete(ctx context.Context, fingerprint string) error {
	// Verify it's a manual record before deleting
	record, err := s.store.GetFeedback(ctx, s.repo, fingerprint)
	if err != nil {
		return err
	}
	if record == nil {
		return fmt.Errorf("feedback not found")
	}
	if record.Source != SourceManual {
		return fmt.Errorf("cannot delete github-managed feedback")
	}
	return s.store.DeleteManualFeedback(ctx, s.repo, fingerprint)
}

// List returns all feedback records for the repo, newest first, up to limit.
func (s *Service) List(ctx context.Context, limit int) ([]*Record, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return s.store.ListFeedback(ctx, s.repo, limit)
}

// Sync reads issues from GitHub, updates feedback based on labels, and cleans up stale records.
func (s *Service) Sync(ctx context.Context) *SyncResult {
	result := &SyncResult{}

	if s.repo == "" || s.githubClient == nil {
		result.ErrorMsg = "GitHub repo or client not configured"
		return result
	}

	// Extract owner and repo from s.repo (expected format: "owner/repo")
	parts := strings.Split(s.repo, "/")
	if len(parts) != 2 {
		result.ErrorMsg = fmt.Sprintf("invalid repo format: %s", s.repo)
		return result
	}
	owner, repo := parts[0], parts[1]

	// Fetch issues with the vulntriage label
	issues, err := s.githubClient.ListIssues(ctx, owner, repo, []string{"vulntriage"}, 100, s.syncMaxPages)
	if err != nil {
		result.ErrorMsg = err.Error()
		result.Complete = false
		return result
	}

	// Track which fingerprints we saw (for cleanup of removed labels)
	seenFingerprints := make(map[string]bool)
	seen := make(map[string]*Record) // fingerprint -> existing record

	for _, issue := range issues {
		// Skip pull requests
		if issue.PullRequest {
			continue
		}

		result.IssuesScanned++

		// Extract fingerprint from body
		fp := ParseMarker(issue.Body)
		if fp == "" {
			result.SkippedUnparseable++
			continue
		}

		// Determine verdict from labels (case-insensitive)
		hasFP := false
		hasConfirmed := false
		for _, label := range issue.Labels {
			labelName := strings.ToLower(label.Name)
			if labelName == s.fpLabel {
				hasFP = true
			}
			if labelName == s.confirmedLabel {
				hasConfirmed = true
			}
		}

		// Decide verdict: both labels means confirmed (manual wins)
		var verdict string
		if hasFP && hasConfirmed {
			result.Conflicts++
			verdict = VerdictConfirmed
		} else if hasFP {
			verdict = VerdictFalsePositive
		} else if hasConfirmed {
			verdict = VerdictConfirmed
		} else {
			// No relevant label, skip this issue
			continue
		}

		seenFingerprints[fp] = true

		// Count by verdict
		if verdict == VerdictFalsePositive {
			result.FalsePositive++
		} else if verdict == VerdictConfirmed {
			result.Confirmed++
		}

		// Parse title for hints
		hints := ParseTitle(issue.Title)

		// Check if we have an existing record
		existing, err := s.store.GetFeedback(ctx, s.repo, fp)
		if err != nil && !strings.Contains(err.Error(), "not found") {
			result.ErrorMsg = fmt.Sprintf("error reading feedback: %v", err)
			result.Complete = false
			return result
		}

		now := time.Now().UTC().Format(time.RFC3339)

		// If a manual record exists, don't overwrite it
		if existing != nil && existing.Source == SourceManual {
			seen[fp] = existing
			continue
		}

		record := &Record{
			Repo:         s.repo,
			Fingerprint:  fp,
			Verdict:      verdict,
			Source:       SourceGitHubLabel,
			IssueNumber:  issue.Number,
			CVE:          hints.CVE,
			CWE:          hints.CWE,
			FileHint:     hints.FileHint,
			PriorityHint: hints.PriorityHint,
			CreatedAt:    now,
			UpdatedAt:    now,
		}

		if existing != nil {
			// Update existing
			record.CreatedAt = existing.CreatedAt
			if existing.Verdict != verdict {
				result.Updated++
			}
		} else {
			// New record
			result.Added++
		}

		if err := s.store.UpsertFeedback(ctx, record); err != nil {
			result.ErrorMsg = fmt.Sprintf("error upserting feedback: %v", err)
			result.Complete = false
			return result
		}

		seen[fp] = record
	}

	// The read was complete and error-free: drop GitHub-sourced records whose
	// label is gone (this includes the case where no labelled issue is left).
	existingRecords, err := s.store.ListFeedback(ctx, s.repo, 500)
	if err != nil {
		result.ErrorMsg = fmt.Sprintf("error reading feedback: %v", err)
		result.Complete = false
		return result
	}
	stale := 0
	for _, rec := range existingRecords {
		if rec.Source == SourceGitHubLabel && !seenFingerprints[rec.Fingerprint] {
			stale++
		}
	}
	toKeep := make([]string, 0, len(seenFingerprints))
	for fp := range seenFingerprints {
		toKeep = append(toKeep, fp)
	}
	if err := s.store.DeleteGithubFeedbackNotIn(ctx, s.repo, toKeep); err != nil {
		result.ErrorMsg = fmt.Sprintf("error cleaning up stale feedback: %v", err)
		result.Complete = false
		return result
	}
	result.Removed = stale
	result.Complete = true
	return result
}

// redactAndSanitize removes control characters, newlines, and applies basic redaction.
func redactAndSanitize(input string) string {
	// Remove control characters and newlines
	output := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1 // Drop
		}
		return r
	}, input)

	// Simple redaction: redact strings that look like secrets (heuristic)
	output = redactSecretLike(output)

	return output
}

// redactSecretLike replaces strings that look like secrets with [REDACTED].
// This is a heuristic: patterns like base64, hex strings, or key= patterns.
func redactSecretLike(s string) string {
	// Regex for common secret patterns:
	// - hex strings of 32+ chars
	// - base64-looking strings with = padding
	// - key=value patterns
	secretPatterns := []*regexp.Regexp{
		regexp.MustCompile(`[a-f0-9]{32,}`),                   // long hex
		regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`),        // base64-like
		regexp.MustCompile(`(?i)(password|secret|token)=\S+`), // key=value
	}

	output := s
	for _, pat := range secretPatterns {
		output = pat.ReplaceAllString(output, "[REDACTED]")
	}
	return output
}
