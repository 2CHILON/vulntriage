package main

import (
	"context"
	"errors"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/2CHILON/vulntriage/orchestrator/internal/feedback"
	"github.com/2CHILON/vulntriage/orchestrator/internal/github"
	"github.com/2CHILON/vulntriage/orchestrator/internal/store"
)

// feedbackStoreAdapter adapts *store.Store (interface{} values) to feedback.Store.
type feedbackStoreAdapter struct {
	store *store.Store
}

func toStoreRecord(r *feedback.Record) *store.FeedbackRecord {
	return &store.FeedbackRecord{
		Repo: r.Repo, Fingerprint: r.Fingerprint, Verdict: r.Verdict, Source: r.Source,
		IssueNumber: r.IssueNumber, CVE: r.CVE, CWE: r.CWE, FileHint: r.FileHint,
		PriorityHint: r.PriorityHint, Note: r.Note,
	}
}

func fromStoreRecord(r *store.FeedbackRecord) *feedback.Record {
	return &feedback.Record{
		Repo: r.Repo, Fingerprint: r.Fingerprint, Verdict: r.Verdict, Source: r.Source,
		IssueNumber: r.IssueNumber, CVE: r.CVE, CWE: r.CWE, FileHint: r.FileHint,
		PriorityHint: r.PriorityHint, Note: r.Note,
		CreatedAt: r.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt: r.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func (a *feedbackStoreAdapter) UpsertFeedback(ctx context.Context, record *feedback.Record) error {
	return a.store.UpsertFeedback(ctx, toStoreRecord(record))
}

func (a *feedbackStoreAdapter) GetFeedback(ctx context.Context, repo, fingerprint string) (*feedback.Record, error) {
	raw, err := a.store.GetFeedback(ctx, repo, fingerprint)
	if err != nil {
		return nil, err
	}
	rec, ok := raw.(*store.FeedbackRecord)
	if !ok || rec == nil {
		return nil, nil // not found
	}
	return fromStoreRecord(rec), nil
}

func (a *feedbackStoreAdapter) ListFeedback(ctx context.Context, repo string, limit int) ([]*feedback.Record, error) {
	raw, err := a.store.ListFeedback(ctx, repo, limit)
	if err != nil {
		return nil, err
	}
	list, ok := raw.([]*store.FeedbackRecord)
	if !ok {
		return nil, errors.New("unexpected feedback list type")
	}
	out := make([]*feedback.Record, 0, len(list))
	for _, r := range list {
		if r != nil {
			out = append(out, fromStoreRecord(r))
		}
	}
	return out, nil
}

func (a *feedbackStoreAdapter) DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error {
	return a.store.DeleteManualFeedback(ctx, repo, fingerprint)
}

func (a *feedbackStoreAdapter) DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error {
	return a.store.DeleteGithubFeedbackNotIn(ctx, repo, fingerprints)
}

// feedbackGitHubAdapter adapts the GitHub client to feedback.GitHubClient. It pages
// through the issues and returns an ERROR if the page limit is reached while pages
// are still full, so the caller never mistakes a partial list for a complete one.
type feedbackGitHubAdapter struct {
	client *github.Client
}

func (a *feedbackGitHubAdapter) ListIssues(ctx context.Context, owner, repo string, labels []string, perPage, maxPages int) ([]*feedback.GitHubIssue, error) {
	label := ""
	if len(labels) > 0 {
		label = labels[0]
	}
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	if maxPages <= 0 {
		maxPages = 5
	}

	// The client drops pull requests, so a short page does not mean "last page".
	// Only an empty page proves the whole list was read.
	var out []*feedback.GitHubIssue
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		items, err := a.client.ListIssues(owner+"/"+repo, label, "all", page, perPage)
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return out, nil // complete
		}
		for _, it := range items {
			gi := &feedback.GitHubIssue{
				Number:      it.Number,
				Title:       it.Title,
				Body:        it.Body,
				State:       it.State,
				PullRequest: it.PullRequest != nil,
			}
			for _, l := range it.Labels {
				gi.Labels = append(gi.Labels, &feedback.GitHubLabel{Name: l.Name})
			}
			out = append(out, gi)
		}
	}
	return nil, errors.New("issue list truncated at the page limit")
}

func getEnvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// buildFeedbackService wires the feedback service. GitHub sync stays disabled
// (nil client) unless both GITHUB_REPO and GITHUB_TOKEN are set.
func buildFeedbackService(st *store.Store, repo string) *feedback.Service {
	fpLabel := getEnvDefault("FEEDBACK_FP_LABEL", feedback.DefaultFPLabel)
	confirmedLabel := getEnvDefault("FEEDBACK_CONFIRMED_LABEL", feedback.DefaultConfirmedLabel)

	maxPages := 5
	if v := os.Getenv("FEEDBACK_SYNC_MAX_PAGES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 20 {
			maxPages = n
		} else {
			log.Printf("warning: invalid FEEDBACK_SYNC_MAX_PAGES, using 5")
		}
	}

	var gh feedback.GitHubClient // nil interface unless configured
	token := os.Getenv("GITHUB_TOKEN")
	if repo != "" && token != "" {
		timeout := 15 * time.Second
		if n, err := strconv.Atoi(os.Getenv("GITHUB_TIMEOUT_SECONDS")); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
		apiURL := getEnvDefault("GITHUB_API_URL", "https://api.github.com")
		gh = &feedbackGitHubAdapter{client: github.NewClient(apiURL, token, timeout)}
	}

	return feedback.NewService(&feedbackStoreAdapter{store: st}, gh, repo, fpLabel, confirmedLabel, maxPages)
}