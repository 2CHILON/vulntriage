package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/2CHILON/vulntriage/orchestrator/internal/github"
)

func fakeIssue(n int, pr bool) map[string]interface{} {
	m := map[string]interface{}{
		"number": n, "title": "t", "body": "b", "state": "open", "html_url": "https://example.invalid/",
		"labels": []map[string]interface{}{{"id": 1, "name": "false-positive", "color": "ededed"}},
	}
	if pr {
		m["pull_request"] = map[string]interface{}{}
	}
	return m
}

func adapterFor(t *testing.T, items []map[string]interface{}) *feedbackGitHubAdapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(items)
	}))
	t.Cleanup(srv.Close)
	return &feedbackGitHubAdapter{client: github.NewClient(srv.URL, "test-token", 5*time.Second)}
}

func TestFeedbackGitHubAdapterCompleteRead(t *testing.T) {
	a := adapterFor(t, []map[string]interface{}{fakeIssue(1, false), fakeIssue(2, true), fakeIssue(3, false)})
	got, err := a.ListIssues(context.Background(), "o", "r", []string{"vulntriage"}, 100, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 issues, got %d", len(got))
	}
	if got[0].Labels[0].Name != "false-positive" {
		t.Errorf("label name not converted: %+v", got[0].Labels)
	}
	if got[0].PullRequest || !got[1].PullRequest {
		t.Error("pull request flag not converted")
	}
}

func TestFeedbackGitHubAdapterTruncatedReadIsAnError(t *testing.T) {
	full := make([]map[string]interface{}, 100)
	for i := range full {
		full[i] = fakeIssue(i+1, false)
	}
	a := adapterFor(t, full) // every page is full, so more pages may exist
	got, err := a.ListIssues(context.Background(), "o", "r", []string{"vulntriage"}, 100, 2)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected a truncation error, got %v", err)
	}
	if got != nil {
		t.Error("a truncated read must not return a partial list")
	}
}