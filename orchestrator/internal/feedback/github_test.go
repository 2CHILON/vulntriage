package feedback

import (
	"bytes"
	"encoding/json"
	"testing"
)

// TestGitHubListIssuesResponseDecoding verifies that realistic GitHub API responses
// with labels as objects, pull_request keys, and body markers are decoded correctly.
func TestGitHubListIssuesResponseDecoding(t *testing.T) {
	// Realistic GitHub ListIssues response with:
	// - Labels as objects (not strings)
	// - A pull request with pull_request key
	// - Issue bodies containing the vulntriage marker
	jsonResponse := `{
  "data": [
    {
      "number": 123,
      "title": "[VulnTriage][critical 95] CVE-2024-1234 in src/app.js",
      "body": "Security issue found.\n<!-- vulntriage:fp=a1b2c3d4e5f6a7b8 -->\nPlease review.",
      "state": "open",
      "labels": [
        {"id": 1, "name": "vulntriage", "color": "ff0000"},
        {"id": 2, "name": "false-positive", "color": "00ff00"}
      ]
    },
    {
      "number": 124,
      "title": "[VulnTriage][high 72] CWE-79 in lib/utils.py",
      "body": "XSS vulnerability.\n<!-- vulntriage:fp=fedcba9876543210 -->\n",
      "state": "closed",
      "labels": [
        {"id": 1, "name": "vulntriage", "color": "ff0000"},
        {"id": 3, "name": "confirmed", "color": "0000ff"}
      ]
    },
    {
      "number": 125,
      "title": "Pull request (should be skipped)",
      "body": "This is a PR.\n<!-- vulntriage:fp=1111111111111111 -->",
      "state": "open",
      "pull_request": {"url": "https://api.github.com/repos/owner/repo/pulls/125"},
      "labels": [
        {"id": 1, "name": "vulntriage", "color": "ff0000"}
      ]
    },
    {
      "number": 126,
      "title": "[VulnTriage][medium 65] finding in config/settings.json",
      "body": "Issue without marker.",
      "state": "open",
      "labels": [
        {"id": 1, "name": "vulntriage", "color": "ff0000"}
      ]
    }
  ]
}`

	// Define a minimal struct that matches the GitHub response format
	type Label struct {
		ID    int    `json:"id"`
		Name  string `json:"name"`
		Color string `json:"color"`
	}

	type PullRequest struct {
		URL string `json:"url"`
	}

	type Issue struct {
		Number      int          `json:"number"`
		Title       string       `json:"title"`
		Body        string       `json:"body"`
		State       string       `json:"state"`
		Labels      []Label      `json:"labels"`
		PullRequest *PullRequest `json:"pull_request,omitempty"`
	}

	type Response struct {
		Data []Issue `json:"data"`
	}

	var resp Response
	decoder := json.NewDecoder(bytes.NewReader([]byte(jsonResponse)))
	if err := decoder.Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(resp.Data) != 4 {
		t.Errorf("expected 4 issues, got %d", len(resp.Data))
	}

	// Test issue 1: should have false-positive label
	issue1 := resp.Data[0]
	if issue1.Number != 123 {
		t.Errorf("issue 1 number: expected 123, got %d", issue1.Number)
	}
	if issue1.Title != "[VulnTriage][critical 95] CVE-2024-1234 in src/app.js" {
		t.Errorf("issue 1 title mismatch")
	}
	if !bytes.Contains([]byte(issue1.Body), []byte("a1b2c3d4e5f6a7b8")) {
		t.Errorf("issue 1 body should contain marker")
	}
	if len(issue1.Labels) != 2 {
		t.Errorf("issue 1 should have 2 labels, got %d", len(issue1.Labels))
	}
	falsePositiveLabelFound := false
	for _, lbl := range issue1.Labels {
		if lbl.Name == "false-positive" {
			falsePositiveLabelFound = true
		}
	}
	if !falsePositiveLabelFound {
		t.Errorf("issue 1 should have false-positive label")
	}

	// Test issue 2: confirmed label
	issue2 := resp.Data[1]
	if issue2.State != "closed" {
		t.Errorf("issue 2 should be closed, got %s", issue2.State)
	}
	confirmedLabelFound := false
	for _, lbl := range issue2.Labels {
		if lbl.Name == "confirmed" {
			confirmedLabelFound = true
		}
	}
	if !confirmedLabelFound {
		t.Errorf("issue 2 should have confirmed label")
	}

	// Test issue 3: should be skipped because it has pull_request key
	issue3 := resp.Data[2]
	if issue3.PullRequest == nil {
		t.Errorf("issue 3 should have pull_request field")
	}

	// Test issue 4: no relevant labels
	issue4 := resp.Data[3]
	if issue4.Body != "Issue without marker." {
		t.Errorf("issue 4 body mismatch")
	}

	// Verify label decoding works as a struct, not string
	testLbl := resp.Data[0].Labels[0]
	if testLbl.Name == "" {
		t.Errorf("label name should be decoded from object")
	}
}
