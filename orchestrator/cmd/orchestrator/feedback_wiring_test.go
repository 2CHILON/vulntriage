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

// adapterWithPages serves pageItems(page) for every requested page number.
func adapterWithPages(t *testing.T, pageItems func(page string) []map[string]interface{}) *feedbackGitHubAdapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		items := pageItems(page)
		if items == nil {
			items = []map[string]interface{}{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(items)
	}))
	t.Cleanup(srv.Close)
	return &feedbackGitHubAdapter{client: github.NewClient(srv.URL, "test-token", 5*time.Second)}
}

func TestFeedbackGitHubAdapterCompleteRead(t *testing.T) {
	a := adapterWithPages(t, func(page string) []map[string]interface{} {
		if page == "1" {
			return []map[string]interface{}{fakeIssue(1, false), fakeIssue(2, true), fakeIssue(3, false)}
		}
		return nil
	})
	got, err := a.ListIssues(context.Background(), "o", "r", []string{"vulntriage"}, 100, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0].Number != 1 || got[1].Number != 3 {
		t.Fatalf("want issues 1 and 3 (the pull request is dropped by the client), got %d items", len(got))
	}
	if len(got[0].Labels) != 1 || got[0].Labels[0].Name != "false-positive" {
		t.Errorf("label objects not converted to names: %+v", got[0].Labels)
	}
}

func TestFeedbackGitHubAdapterReadsAllPages(t *testing.T) {
	a := adapterWithPages(t, func(page string) []map[string]interface{} {
		switch page {
		case "1":
			full := make([]map[string]interface{}, 100)
			for i := range full {
				full[i] = fakeIssue(i+1, false)
			}
			return full
		case "2":
			return []map[string]interface{}{fakeIssue(101, false), fakeIssue(102, false)}
		}
		return nil
	})
	got, err := a.ListIssues(context.Background(), "o", "r", []string{"vulntriage"}, 100, 5)
	if err != nil || len(got) != 102 {
		t.Fatalf("want 102 issues across two pages and no error, got %d, %v", len(got), err)
	}
}

func TestFeedbackGitHubAdapterTruncatedReadIsAnError(t *testing.T) {
	a := adapterWithPages(t, func(page string) []map[string]interface{} {
		full := make([]map[string]interface{}, 100)
		for i := range full {
			full[i] = fakeIssue(i+1, false)
		}
		return full // every page is full, so more pages may exist
	})
	got, err := a.ListIssues(context.Background(), "o", "r", []string{"vulntriage"}, 100, 2)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected a truncation error, got %v", err)
	}
	if got != nil {
		t.Error("a truncated read must not return a partial list")
	}
}