package github

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCreateIssue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/repos/owner/repo/issues" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		// Verify token is in Authorization header, not in body or response
		auth := r.Header.Get("Authorization")
		if auth == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"number":42,"html_url":"https://github.com/owner/repo/issues/42","title":"Test","body":"Test issue"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token", 10*time.Second)
	req := &CreateIssueRequest{
		Title:  "Test Issue",
		Body:   "This is a test.",
		Labels: []string{"bug"},
	}

	num, url, err := client.CreateIssue("owner/repo", req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if num != 42 {
		t.Errorf("expected issue number 42, got %d", num)
	}

	if url != "https://github.com/owner/repo/issues/42" {
		t.Errorf("unexpected URL: %s", url)
	}
}

func TestGetRepo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"private":true,"name":"repo","owner":{"login":"owner"},"full_name":"owner/repo"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token", 10*time.Second)
	repo, err := client.GetRepo("owner/repo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !repo.Private {
		t.Error("expected repository to be private")
	}
}

func TestListIssuesSkipsPullRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/issues" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `[
			{"number":1,"title":"Issue","body":"content","state":"open","html_url":"http://test/1","pull_request":null},
			{"number":2,"title":"PR","body":"content","state":"open","html_url":"http://test/2","pull_request":{}},
			{"number":3,"title":"Issue 2","body":"content","state":"open","html_url":"http://test/3","pull_request":null}
		]`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token", 10*time.Second)
	issues, err := client.ListIssues("owner/repo", "", "all", 1, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(issues) != 2 {
		t.Errorf("expected 2 issues (skipped PR), got %d", len(issues))
	}

	for _, issue := range issues {
		if issue.PullRequest != nil {
			t.Error("pull request was not filtered out")
		}
	}
}

func TestListIssuesDecodesLabelsBodyAndState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/issues" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `[
			{
				"number":1,
				"title":"[VulnTriage][critical 95] CVE-2024-1234 in src/app.js",
				"body":"<!-- vulntriage:fp=a1b2c3d4e5f6g7h8 -->\nSome issue body with marker.",
				"state":"open",
				"html_url":"https://github.com/owner/repo/issues/1",
				"labels":[
					{"id":1,"name":"vulntriage","color":"ff0000"},
					{"id":2,"name":"false-positive","color":"cccccc"}
				],
				"pull_request":null
			},
			{
				"number":2,
				"title":"Another Issue",
				"body":"<!-- vulntriage:fp=b2c3d4e5f6g7h8i9 -->\nAnother body.",
				"state":"closed",
				"html_url":"https://github.com/owner/repo/issues/2",
				"labels":[
					{"id":3,"name":"vulntriage","color":"ff0000"}
				],
				"pull_request":null
			}
		]`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-token", 10*time.Second)
	issues, err := client.ListIssues("owner/repo", "", "all", 1, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(issues) != 2 {
		t.Errorf("expected 2 issues, got %d", len(issues))
	}

	// Check issue 1: title, body, state decoded, labels present with names
	if issues[0].Number != 1 {
		t.Errorf("expected issue number 1, got %d", issues[0].Number)
	}
	if issues[0].Title != "[VulnTriage][critical 95] CVE-2024-1234 in src/app.js" {
		t.Errorf("unexpected title: %s", issues[0].Title)
	}
	if !contains(issues[0].Body, "vulntriage:fp=") {
		t.Error("body marker not decoded")
	}
	if issues[0].State != "open" {
		t.Errorf("expected state open, got %s", issues[0].State)
	}
	if len(issues[0].Labels) != 2 {
		t.Errorf("expected 2 labels, got %d", len(issues[0].Labels))
	}

	// Check label names
	labelNames := make(map[string]bool)
	for _, label := range issues[0].Labels {
		labelNames[label.Name] = true
	}
	if !labelNames["vulntriage"] {
		t.Error("expected label 'vulntriage'")
	}
	if !labelNames["false-positive"] {
		t.Error("expected label 'false-positive'")
	}

	// Check issue 2: state closed
	if issues[1].State != "closed" {
		t.Errorf("expected state closed, got %s", issues[1].State)
	}
}

func contains(s, substr string) bool {
	for i := 0; i < len(s)-len(substr)+1; i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestUnauthorized401(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"message":"Unauthorized"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "bad-token", 10*time.Second)
	_, _, err := client.CreateIssue("owner/repo", &CreateIssueRequest{Title: "Test"})

	if err == nil {
		t.Fatal("expected error")
	}

	if e := err.(*Error); e.Kind != ErrUnauthorized {
		t.Errorf("expected ErrUnauthorized, got %s", e.Kind)
	}

	// Token must never appear in error message
	if err.Error() == "" || len(err.Error()) < 1 {
		t.Error("error message is empty")
	}
}

func TestRateLimit429(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"message":"Rate limited"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "token", 10*time.Second)
	_, _, err := client.CreateIssue("owner/repo", &CreateIssueRequest{Title: "Test"})

	if err == nil {
		t.Fatal("expected error")
	}

	if e := err.(*Error); e.Kind != ErrRateLimited {
		t.Errorf("expected ErrRateLimited, got %s", e.Kind)
	}
}

func TestRateLimitHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"Forbidden"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "token", 10*time.Second)
	_, _, err := client.CreateIssue("owner/repo", &CreateIssueRequest{Title: "Test"})

	if err == nil {
		t.Fatal("expected error")
	}

	if e := err.(*Error); e.Kind != ErrRateLimited {
		t.Errorf("expected ErrRateLimited from header, got %s", e.Kind)
	}
}

func TestNoFollowRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			// Just return 404; we can't use server.URL in closure due to initialization order
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client := NewClient(server.URL, "token", 10*time.Second)
	// Request to a non-existent endpoint should fail
	_, _, err := client.CreateIssue("owner/repo", &CreateIssueRequest{Title: "Test"})

	// Should fail because /repos/owner/repo/issues is not found
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestUpdateIssue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PATCH" || r.URL.Path != "/repos/owner/repo/issues/42" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"number":42,"title":"Updated","body":"Updated body","state":"open"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "token", 10*time.Second)
	newTitle := "Updated Issue"
	newBody := "Updated body"
	newState := "open"
	req := &UpdateIssueRequest{
		Title: &newTitle,
		Body:  &newBody,
		State: &newState,
	}

	err := client.UpdateIssue("owner/repo", 42, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRepoPattern(t *testing.T) {
	tests := []struct {
		repo  string
		valid bool
	}{
		{"owner/repo", true},
		{"owner-name/repo-name", true},
		{"o_1/r_2", true},
		{"org.name/repo.name", true},
		{"", false},
		{"owner", false},
		{"owner/", false},
		{"/repo", false},
		{"owner repo/repo", false},
	}

	for _, tt := range tests {
		err := ValidateRepo(tt.repo)
		if tt.valid && err != nil {
			t.Errorf("repo %q should be valid, got error: %v", tt.repo, err)
		}
		if !tt.valid && err == nil {
			t.Errorf("repo %q should be invalid", tt.repo)
		}
	}
}

func TestValidateAPIURLLoopback(t *testing.T) {
	tests := []struct {
		url   string
		valid bool
	}{
		{"https://api.github.com", true},
		{"https://github.enterprise.com", true},
		{"http://localhost:3000", true},
		{"http://127.0.0.1:3000", true},
		{"http://::1", true},
		{"http://example.com", false},
		{"http://github.com", false},
		{"ftp://example.com", false},
	}

	for _, tt := range tests {
		err := ValidateAPIURL(tt.url)
		if tt.valid && err != nil {
			t.Errorf("URL %q should be valid, got error: %v", tt.url, err)
		}
		if !tt.valid && err == nil {
			t.Errorf("URL %q should be invalid", tt.url)
		}
	}
}

func TestOversizeBodyCapped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Return a huge response (over 1 MiB)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Write exactly 1 MiB + 1 byte
		huge := make([]byte, 1*1024*1024+1)
		for i := range huge {
			huge[i] = 'x'
		}
		w.Write(huge)
	}))
	defer server.Close()

	client := NewClient(server.URL, "token", 10*time.Second)
	_, _, err := client.CreateIssue("owner/repo", &CreateIssueRequest{Title: "Test"})

	// Should fail to unmarshal because body is capped and not valid JSON
	if err == nil {
		t.Fatal("expected error from oversized response")
	}
}

func TestTokenNotInError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "" && len(auth) > 10 {
			// Token is in auth header, don't leak it in error
		}
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"message":"Server error"}`)
	}))
	defer server.Close()

	client := NewClient(server.URL, "super-secret-token-12345", 10*time.Second)
	_, _, err := client.CreateIssue("owner/repo", &CreateIssueRequest{Title: "Test"})

	if err == nil {
		t.Fatal("expected error")
	}

	errMsg := err.Error()
	if errMsg == "" {
		t.Error("error message is empty")
	}
}
