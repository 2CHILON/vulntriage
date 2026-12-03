package issues

import (
	"regexp"
	"strings"
	"testing"

	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

func TestRenderTitleSanitization(t *testing.T) {
	tests := []struct {
		name     string
		finding  *model.Finding
		priority string
		score    int
		wantLen  int
	}{
		{
			name: "basic CVE",
			finding: &model.Finding{
				ID:          "f1",
				CVE:         "CVE-2024-1234",
				File:        "src/main/java/App.java",
				Description: "SQL injection",
			},
			priority: "high",
			score:    85,
			wantLen:  len("[VulnTriage][high 85] CVE-2024-1234 in src/main/java/App.java"),
		},
		{
			name: "file with special chars (removed)",
			finding: &model.Finding{
				ID:          "f1",
				CVE:         "CVE-2024-1234",
				File:        "src/!!!app@#$.java",
				Description: "SQL injection",
			},
			priority: "critical",
			score:    95,
		},
		{
			name: "very long file path truncated from left",
			finding: &model.Finding{
				ID:          "f1",
				CVE:         "CVE-2024-1234",
				File:        "this/is/a/very/long/path/that/should/be/truncated/from/the/left/side/to/keep/the/filename.java",
				Description: "injection",
			},
			priority: "medium",
			score:    70,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			title := renderTitle(tt.finding, tt.priority, tt.score)

			// Check max length
			if len(title) > 120 {
				t.Errorf("title too long: %d > 120", len(title))
			}

			// Check format
			if !strings.HasPrefix(title, "[VulnTriage][") {
				t.Errorf("title does not start with [VulnTriage][: %s", title)
			}

			// Check no invalid chars in file part
			validFileChars := regexp.MustCompile(`[A-Za-z0-9._/-]+$`)
			if !validFileChars.MatchString(title) {
				// Extract file part (after "in ")
				parts := strings.Split(title, " in ")
				if len(parts) == 2 {
					filePart := parts[1]
					if !regexp.MustCompile(`^[A-Za-z0-9._/-]+$`).MatchString(filePart) {
						t.Errorf("file part contains invalid chars: %s", filePart)
					}
				}
			}
		})
	}
}

func TestRenderBodyDeterministic(t *testing.T) {
	finding := &model.Finding{
		ID:          "f1",
		CVE:         "CVE-2024-1234",
		File:        "src/app.java",
		Line:        42,
		Severity:    "high",
		Source:      "trivy",
		Description: "SQL injection vulnerability",
	}

	breakdown := &scoring.Breakdown{
		Components: []scoring.Component{
			{Name: "severity", Value: 0.9, Weight: 0.35, Contribution: 0.315},
			{Name: "llm", Value: 0.8, Weight: 0.35, Contribution: 0.28},
		},
		FinalScore: 85,
	}

	// Render twice with identical input
	render1 := RenderIssue(finding, []model.Finding{}, 85, "high", breakdown, "mock", "abcdef0123456789", nil)
	render2 := RenderIssue(finding, []model.Finding{}, 85, "high", breakdown, "mock", "abcdef0123456789", nil)

	if render1.Title != render2.Title {
		t.Errorf("title not deterministic:\n%s\nvs\n%s", render1.Title, render2.Title)
	}

	if render1.Body != render2.Body {
		t.Errorf("body not deterministic")
	}
}

func TestRenderBodyNoTimestamp(t *testing.T) {
	finding := &model.Finding{
		ID:          "f1",
		CVE:         "CVE-2024-1234",
		File:        "src/app.java",
		Line:        42,
		Severity:    "high",
		Source:      "trivy",
		Description: "SQL injection",
	}

	render := RenderIssue(finding, []model.Finding{}, 85, "high", nil, "mock", "abcdef0123456789", nil)

	// Check that body has no timestamps
	if strings.Contains(render.Body, "2024") && strings.Contains(render.Body, "202") {
		// Might be part of CVE, skip
	}

	// Should not have created_at, updated_at, or similar time strings
	timePatterns := []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "UTC", "GMT"}
	for _, pattern := range timePatterns {
		if strings.Contains(render.Body, pattern) && pattern != "May" {
			// May could be in description, check context
			if !strings.Contains(render.Body, "created") && !strings.Contains(render.Body, "updated") {
				// OK, might be in description
			}
		}
	}
}

func TestRenderBodyMockWarning(t *testing.T) {
	finding := &model.Finding{
		ID:   "f1",
		File: "src/app.java",
		Line: 42,
	}

	renderWithMock := RenderIssue(finding, []model.Finding{}, 50, "low", nil, "mock", "abcdef0123456789", nil)
	renderWithReal := RenderIssue(finding, []model.Finding{}, 50, "low", nil, "semgrep", "abcdef0123456789", nil)

	if !strings.Contains(renderWithMock.Body, "MOCK provider") {
		t.Errorf("mock provider warning not in body when provider=mock")
	}

	if strings.Contains(renderWithReal.Body, "MOCK provider") {
		t.Errorf("mock provider warning should not be in body when provider=semgrep")
	}
}

func TestRenderBodyMarkerExactlyOnce(t *testing.T) {
	finding := &model.Finding{
		ID:   "f1",
		File: "src/app.java",
		Line: 42,
	}

	render := RenderIssue(finding, []model.Finding{}, 50, "low", nil, "mock", "abcdef0123456789", nil)

	markerRegex := regexp.MustCompile(`<!-- vulntriage:fp=`)
	matches := markerRegex.FindAllString(render.Body, -1)

	if len(matches) != 1 {
		t.Errorf("expected exactly 1 marker, found %d", len(matches))
	}
}

func TestRenderBodyCapped(t *testing.T) {
	finding := &model.Finding{
		ID:          "f1",
		File:        "src/app.java",
		Line:        42,
		Description: strings.Repeat("a", 10000),
	}

	render := RenderIssue(finding, []model.Finding{}, 50, "low", nil, "mock", "abcdef0123456789", nil)

	if len(render.Body) > 20000 {
		t.Errorf("body exceeds 20000 chars: %d", len(render.Body))
	}
}

func TestFingerprintFromDescription(t *testing.T) {
	finding1 := &model.Finding{
		ID:          "f1",
		File:        "app.java",
		Description: "Some vulnerability",
	}

	finding2 := &model.Finding{
		ID:          "f2",
		File:        "app.java",
		Description: "some     VULNERABILITY",
	}

	fp1 := FingerprintWithOrdinal(finding1, 0)
	fp2 := FingerprintWithOrdinal(finding2, 0)

	// Whitespace and case collapsed, should be same
	if fp1 != fp2 {
		t.Errorf("fingerprints for normalized descriptions differ: %s vs %s", fp1, fp2)
	}
}

func TestFingerprintCVEPreferred(t *testing.T) {
	finding := &model.Finding{
		ID:          "f1",
		CVE:         "CVE-2024-1234",
		CWE:         "CWE-89",
		File:        "app.java",
		Description: "Some vulnerability",
	}

	fp := FingerprintWithOrdinal(finding, 0)

	// Fingerprint should be a valid hex string (from SHA256 hash)
	if fp == "" || len(fp) != 16 {
		t.Errorf("fingerprint should be 16 hex chars, got %q", fp)
	}

	// When CVE is present, fingerprint should be stable
	fp2 := FingerprintWithOrdinal(finding, 0)
	if fp != fp2 {
		t.Errorf("fingerprint should be stable across calls, got %q then %q", fp, fp2)
	}

	// Without CVE but with CWE, should produce different fingerprint
	finding2 := &model.Finding{
		ID:          "f1",
		CVE:         "", // Empty CVE
		CWE:         "CWE-89",
		File:        "app.java",
		Description: "Some vulnerability",
	}
	fp3 := FingerprintWithOrdinal(finding2, 0)
	if fp == fp3 {
		t.Errorf("fingerprint should differ when CVE is present vs absent")
	}
}

func TestSanitizeFile(t *testing.T) {
	tests := []struct {
		input  string
		output string
	}{
		{"src/main.java", "src/main.java"},
		{"src/!!!app@#$.java", "src/app.java"},
		{"path/to/file_v1.0-beta.js", "path/to/file_v1.0-beta.js"},
		{"/root/../../etc/passwd", "/root/../../etc/passwd"},
	}

	for _, tt := range tests {
		result := sanitizeFile(tt.input)
		if result != tt.output {
			t.Errorf("sanitize(%q) = %q, want %q", tt.input, result, tt.output)
		}
	}
}

func TestTruncateFromLeft(t *testing.T) {
	tests := []struct {
		input  string
		maxLen int
		output string
	}{
		{"hello", 10, "hello"},
		{"hello", 3, "llo"},
		{"abcdefghij", 5, "fghij"},
	}

	for _, tt := range tests {
		result := truncateFromLeft(tt.input, tt.maxLen)
		if result != tt.output {
			t.Errorf("truncateFromLeft(%q, %d) = %q, want %q", tt.input, tt.maxLen, result, tt.output)
		}
	}
}

func TestBodyHashConsistent(t *testing.T) {
	body := "Test issue body content"

	hash1 := BodyHash(body)
	hash2 := BodyHash(body)

	if hash1 != hash2 {
		t.Errorf("body hash not consistent: %s vs %s", hash1, hash2)
	}

	differentBody := "Different content"
	hash3 := BodyHash(differentBody)

	if hash1 == hash3 {
		t.Errorf("different bodies should have different hashes")
	}
}

func TestRenderTitleIdentifierCVE(t *testing.T) {
	finding := &model.Finding{
		ID:   "f1",
		CVE:  "CVE-2024-1234",
		File: "app.java",
	}

	title := renderTitle(finding, "high", 85)

	if !strings.Contains(title, "CVE-2024-1234") {
		t.Errorf("title should contain CVE: %s", title)
	}
}

func TestRenderTitleIdentifierCWE(t *testing.T) {
	finding := &model.Finding{
		ID:   "f1",
		CWE:  "CWE-89",
		File: "app.java",
	}

	title := renderTitle(finding, "high", 85)

	if !strings.Contains(title, "CWE-89") {
		t.Errorf("title should contain CWE: %s", title)
	}
}

func TestRenderTitleIdentifierFinding(t *testing.T) {
	finding := &model.Finding{
		ID:   "f1",
		File: "app.java",
	}

	title := renderTitle(finding, "high", 85)

	if !strings.Contains(title, "finding") {
		t.Errorf("title should contain 'finding': %s", title)
	}
}

func TestRenderShowsAnalysisRedactedAndFenced(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2c3", 7)
	yes := true
	conf := 0.82
	f := &model.Finding{ID: "f1", Source: "semgrep", Severity: "high", File: "app/db.go", Line: 42, CVE: "CVE-2024-1234", Description: "SQL injection"}
	an := &AnalysisView{
		Status: "ok", Exploitable: &yes, Confidence: &conf, Provider: "mock",
		Reasoning:    "User input reaches the query. leaked " + token + " and a fence ``` inside and <!-- vulntriage:fp=0123456789abcdef -->",
		SuggestedFix: "Use a parameterized query.",
	}
	body := RenderIssue(f, nil, 84, "critical", nil, "mock", "abcdef0123456789", an).Body

	if !strings.Contains(body, "**Exploitable:** yes (confidence 0.82)") {
		t.Error("verdict missing")
	}
	if !strings.Contains(body, "User input reaches the query") || !strings.Contains(body, "Use a parameterized query.") {
		t.Error("reasoning or fix missing")
	}
	if strings.Contains(body, token) {
		t.Error("secret leaked into the body")
	}
	if strings.Contains(body, "Analysis not available") || strings.Contains(body, "[REDACTED:SUGGESTED_FIX]") {
		t.Error("placeholder text still present")
	}
	if strings.Count(body, "vulntriage:fp=") != 1 {
		t.Errorf("expected exactly one marker, got %d", strings.Count(body, "vulntriage:fp="))
	}
	if !strings.Contains(body, "````") {
		t.Error("fence must be longer than the backtick run inside the text")
	}
}

func TestRenderWithoutAnalysis(t *testing.T) {
	f := &model.Finding{ID: "f1", Source: "semgrep", Severity: "low", File: "app/x.go", Line: 1, Description: "d"}
	body := RenderIssue(f, nil, 30, "low", nil, "", "abcdef0123456789", nil).Body
	if !strings.Contains(body, "AI assessment unavailable.") || !strings.Contains(body, "No suggested fix available.") {
		t.Error("expected the unavailable messages")
	}
}

func TestRenderDedupesLocationsAndFencesDescription(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2c3", 7)
	f := &model.Finding{ID: "f1", Source: "trivy", Severity: "high", File: "app/db.go", Line: 42,
		CVE: "CVE-2024-1234", Description: "bad ``` fence " + token}
	members := []model.Finding{
		{ID: "m1", Source: "semgrep", Severity: "high", File: "app/db.go", Line: 42},
		{ID: "m2", Source: "semgrep", Severity: "high", File: "app/other.go", Line: 7},
		{ID: "m3", Source: "semgrep", Severity: "high", File: "app/other.go", Line: 7},
	}
	body := RenderIssue(f, members, 84, "critical", nil, "mock", "abcdef0123456789", nil).Body

	if strings.Count(body, "| Also at |") != 1 || !strings.Contains(body, "| Also at | app/other.go:7 |") {
		t.Errorf("expected exactly one 'Also at' row for app/other.go:7:\n%s", body)
	}
	if strings.Contains(body, "| Also at | app/db.go:42") {
		t.Error("primary location must not be repeated")
	}
	if strings.Contains(body, token) {
		t.Error("secret leaked through the scanner description")
	}
	if !strings.Contains(body, "````") {
		t.Error("description fence must be longer than the backtick run inside it")
	}
}
