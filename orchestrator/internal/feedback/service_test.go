package feedback

import (
	"context"
	"testing"
	"time"
)

// MockStore implements the Store interface for testing.
type MockStore struct {
	feedback map[string]*Record // key: repo#fingerprint
	calls    struct {
		upserted       []*Record
		deleted        []string
		deleted_github []string
	}
}

func NewMockStore() *MockStore {
	return &MockStore{
		feedback: make(map[string]*Record),
	}
}

func (m *MockStore) UpsertFeedback(ctx context.Context, record *Record) error {
	if record == nil {
		return nil
	}
	key := record.Repo + "#" + record.Fingerprint

	// Check if manual record exists
	if existing, ok := m.feedback[key]; ok {
		if existing.Source == SourceManual && record.Source == SourceGitHubLabel {
			return nil
		}
	}

	m.feedback[key] = record
	m.calls.upserted = append(m.calls.upserted, record)
	return nil
}

func (m *MockStore) GetFeedback(ctx context.Context, repo, fingerprint string) (*Record, error) {
	key := repo + "#" + fingerprint
	if record, ok := m.feedback[key]; ok {
		return record, nil
	}
	return nil, nil
}

func (m *MockStore) ListFeedback(ctx context.Context, repo string, limit int) ([]*Record, error) {
	var records []*Record
	for _, record := range m.feedback {
		if record.Repo == repo {
			records = append(records, record)
			if len(records) >= limit {
				break
			}
		}
	}
	return records, nil
}

func (m *MockStore) DeleteManualFeedback(ctx context.Context, repo, fingerprint string) error {
	key := repo + "#" + fingerprint
	if record, ok := m.feedback[key]; ok {
		if record.Source == SourceManual {
			delete(m.feedback, key)
			m.calls.deleted = append(m.calls.deleted, fingerprint)
		}
	}
	return nil
}

func (m *MockStore) DeleteGithubFeedbackNotIn(ctx context.Context, repo string, fingerprints []string) error {
	keep := make(map[string]bool)
	for _, fp := range fingerprints {
		keep[fp] = true
	}

	toDelete := []string{}
	for key, record := range m.feedback {
		if record.Repo == repo && record.Source == SourceGitHubLabel {
			if !keep[record.Fingerprint] {
				toDelete = append(toDelete, record.Fingerprint)
				delete(m.feedback, key)
			}
		}
	}
	m.calls.deleted_github = append(m.calls.deleted_github, toDelete...)
	return nil
}

// MockGitHubClient implements GitHubClient for testing.
type MockGitHubClient struct {
	issues []*GitHubIssue
	calls  struct {
		listIssueCalls int
	}
}

func NewMockGitHubClient(issues []*GitHubIssue) *MockGitHubClient {
	return &MockGitHubClient{issues: issues}
}

func (m *MockGitHubClient) ListIssues(ctx context.Context, owner, repo string, labels []string, perPage, maxPages int) ([]*GitHubIssue, error) {
	m.calls.listIssueCalls++
	return m.issues, nil
}

func TestServiceRecordManualFeedback(t *testing.T) {
	store := NewMockStore()
	service := NewService(store, nil, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	record, err := service.Record(context.Background(), "abc123def456", VerdictFalsePositive, "This is a false positive", "CVE-2024-1234", "", "src/file.js", "high")
	if err != nil {
		t.Fatalf("Record failed: %v", err)
	}

	if record == nil {
		t.Fatal("Expected record, got nil")
	}

	if record.Verdict != VerdictFalsePositive {
		t.Errorf("Expected verdict %s, got %s", VerdictFalsePositive, record.Verdict)
	}

	if record.Source != SourceManual {
		t.Errorf("Expected source %s, got %s", SourceManual, record.Source)
	}
}

func TestServiceSync(t *testing.T) {
	store := NewMockStore()
	issues := []*GitHubIssue{
		{
			Number: 1,
			Title:  "[VulnTriage][critical 95] CVE-2024-1234 in src/app.js",
			Body:   "Issue body\n<!-- vulntriage:fp=1111111111111111 -->\n",
			State:  "open",
			Labels: []*GitHubLabel{
				{Name: "vulntriage"},
				{Name: "false-positive"},
			},
		},
		{
			Number: 2,
			Title:  "[VulnTriage][high 72] CWE-79 in lib/utils.py",
			Body:   "XSS\n<!-- vulntriage:fp=2222222222222222 -->\n",
			State:  "open",
			Labels: []*GitHubLabel{
				{Name: "vulntriage"},
				{Name: "confirmed"},
			},
		},
		{
			Number:      3,
			Title:       "PR (should be skipped)",
			Body:        "<!-- vulntriage:fp=3333333333333333 -->",
			State:       "open",
			PullRequest: true,
			Labels: []*GitHubLabel{
				{Name: "vulntriage"},
			},
		},
	}

	client := NewMockGitHubClient(issues)
	service := NewService(store, client, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	result := service.Sync(context.Background())

	if result.IssuesScanned != 2 {
		t.Errorf("Expected 2 issues scanned (excluding PR), got %d", result.IssuesScanned)
	}

	if result.FalsePositive != 1 {
		t.Errorf("Expected 1 false positive, got %d", result.FalsePositive)
	}

	if result.Confirmed != 1 {
		t.Errorf("Expected 1 confirmed, got %d", result.Confirmed)
	}

	if !result.Complete {
		t.Errorf("Expected sync to be complete")
	}
}

func TestServiceSyncCaseInsensitiveLabels(t *testing.T) {
	store := NewMockStore()
	issues := []*GitHubIssue{
		{
			Number: 1,
			Title:  "[VulnTriage][high 70] CVE-2024-999 in file.go",
			Body:   "<!-- vulntriage:fp=aaaaaaaaaaaaaaaa -->",
			State:  "open",
			Labels: []*GitHubLabel{
				{Name: "vulntriage"},
				{Name: "FALSE-POSITIVE"}, // uppercase
			},
		},
	}

	client := NewMockGitHubClient(issues)
	service := NewService(store, client, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	result := service.Sync(context.Background())

	if result.FalsePositive != 1 {
		t.Errorf("Expected case-insensitive label matching, got %d false positives", result.FalsePositive)
	}
}

func TestServiceSyncBothLabels(t *testing.T) {
	store := NewMockStore()
	issues := []*GitHubIssue{
		{
			Number: 1,
			Title:  "[VulnTriage][high 70] CVE-2024-999 in file.go",
			Body:   "<!-- vulntriage:fp=bbbbbbbbbbbbbbbb -->",
			State:  "open",
			Labels: []*GitHubLabel{
				{Name: "vulntriage"},
				{Name: "false-positive"},
				{Name: "confirmed"}, // both labels
			},
		},
	}

	client := NewMockGitHubClient(issues)
	service := NewService(store, client, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	result := service.Sync(context.Background())

	if result.Conflicts != 1 {
		t.Errorf("Expected 1 conflict, got %d", result.Conflicts)
	}

	if result.Confirmed != 1 {
		t.Errorf("Expected verdict to be confirmed (conflict resolved to confirmed), got %d", result.Confirmed)
	}
}

func TestServiceManualNotOverwrittenByGitHub(t *testing.T) {
	store := NewMockStore()

	// Pre-insert a manual record
	manualRecord := &Record{
		Repo:        "owner/repo",
		Fingerprint: "cccccccccccccccc",
		Verdict:     VerdictConfirmed,
		Source:      SourceManual,
		Note:        "Manual feedback",
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	store.UpsertFeedback(context.Background(), manualRecord)

	// Try to sync GitHub label for same fingerprint
	issues := []*GitHubIssue{
		{
			Number: 1,
			Title:  "[VulnTriage][high 70] CVE-2024-999 in file.go",
			Body:   "<!-- vulntriage:fp=cccccccccccccccc -->",
			State:  "open",
			Labels: []*GitHubLabel{
				{Name: "vulntriage"},
				{Name: "false-positive"}, // different verdict
			},
		},
	}

	client := NewMockGitHubClient(issues)
	service := NewService(store, client, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	service.Sync(context.Background())

	// Verify manual record was not overwritten
	record, _ := store.GetFeedback(context.Background(), "owner/repo", "cccccccccccccccc")
	if record.Verdict != VerdictConfirmed {
		t.Errorf("Manual record was overwritten by GitHub label")
	}

	if record.Source != SourceManual {
		t.Errorf("Manual source was changed to %s", record.Source)
	}
}

func TestServiceDelete(t *testing.T) {
	store := NewMockStore()
	service := NewService(store, nil, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	// Record manual feedback
	service.Record(context.Background(), "dddddddddddddddd", VerdictFalsePositive, "", "", "", "", "")

	// Delete it
	err := service.Delete(context.Background(), "dddddddddddddddd")
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	// Verify it's gone
	record, _ := store.GetFeedback(context.Background(), "owner/repo", "dddddddddddddddd")
	if record != nil {
		t.Errorf("Record should be deleted")
	}
}

func TestServiceDeleteGitHubManaged(t *testing.T) {
	store := NewMockStore()
	service := NewService(store, nil, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	// Pre-insert a GitHub-managed record
	githubRecord := &Record{
		Repo:        "owner/repo",
		Fingerprint: "eeeeeeeeeeeeeeee",
		Verdict:     VerdictFalsePositive,
		Source:      SourceGitHubLabel,
		IssueNumber: 1,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	store.UpsertFeedback(context.Background(), githubRecord)

	// Try to delete - should fail
	err := service.Delete(context.Background(), "eeeeeeeeeeeeeeee")
	if err == nil {
		t.Errorf("Should not be able to delete GitHub-managed feedback")
	}
}

func TestServiceList(t *testing.T) {
	store := NewMockStore()
	service := NewService(store, nil, "owner/repo", DefaultFPLabel, DefaultConfirmedLabel, 5)

	// Record several feedback items
	for i := 0; i < 5; i++ {
		fp := string(rune(0x61+i)) + "1234567890123456"[1:]
		service.Record(context.Background(), fp, VerdictFalsePositive, "", "", "", "", "")
	}

	// List with limit
	records, err := service.List(context.Background(), 3)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}

	if len(records) != 3 {
		t.Errorf("Expected 3 records, got %d", len(records))
	}
}
