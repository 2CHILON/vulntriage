package feedback

import (
	"testing"
)

func TestParseMarker(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		expected string
	}{
		{
			name:     "valid marker",
			body:     "Some text\n<!-- vulntriage:fp=a1b2c3d4e5f6a7b8 -->\nMore text",
			expected: "a1b2c3d4e5f6a7b8",
		},
		{
			name:     "marker with extra spaces",
			body:     "<!-- vulntriage:fp=fedcba9876543210 -->",
			expected: "fedcba9876543210",
		},
		{
			name:     "forged second marker ignored",
			body:     "<!-- vulntriage:fp=a1b2c3d4e5f6a7b8 -->\n<!-- vulntriage:fp=ffffffffffffffff -->",
			expected: "a1b2c3d4e5f6a7b8",
		},
		{
			name:     "marker with invalid hex (too short)",
			body:     "<!-- vulntriage:fp=a1b2c3d4 -->",
			expected: "",
		},
		{
			name:     "marker with uppercase hex (invalid)",
			body:     "<!-- vulntriage:fp=A1B2C3D4E5F6A7B8 -->",
			expected: "",
		},
		{
			name:     "marker with non-hex chars",
			body:     "<!-- vulntriage:fp=a1b2c3d4e5f6a7bx -->",
			expected: "",
		},
		{
			name:     "empty body",
			body:     "",
			expected: "",
		},
		{
			name:     "no marker",
			body:     "Just some text without a marker",
			expected: "",
		},
		{
			name:     "malformed marker (no closing)",
			body:     "<!-- vulntriage:fp=a1b2c3d4e5f6a7b8",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseMarker(tt.body)
			if got != tt.expected {
				t.Errorf("ParseMarker(%q) = %q, expected %q", tt.body, got, tt.expected)
			}
		})
	}
}

func TestParseTitleMatches(t *testing.T) {
	tests := []struct {
		name        string
		title       string
		expectMatch bool
		cve         string
		cwe         string
		priority    string
		fileHint    string
	}{
		{
			name:        "complete CVE title",
			title:       "[VulnTriage][critical 95] CVE-2024-1234 in src/app.js",
			expectMatch: true,
			priority:    "critical",
			cve:         "CVE-2024-1234",
			fileHint:    "src/app.js",
		},
		{
			name:        "CWE title",
			title:       "[VulnTriage][high 72] CWE-79 in lib/utils.py",
			expectMatch: true,
			priority:    "high",
			cwe:         "CWE-79",
			fileHint:    "lib/utils.py",
		},
		{
			name:        "finding title",
			title:       "[VulnTriage][medium 65] finding in config/settings.json",
			expectMatch: true,
			priority:    "medium",
			fileHint:    "config/settings.json",
		},
		{
			name:        "low priority",
			title:       "[VulnTriage][low 30] CVE-2023-5678 in test.txt",
			expectMatch: true,
			priority:    "low",
			cve:         "CVE-2023-5678",
			fileHint:    "test.txt",
		},
		{
			name:        "file with dots",
			title:       "[VulnTriage][high 85] CWE-200 in lib.auth.controller.ts",
			expectMatch: true,
			priority:    "high",
			cwe:         "CWE-200",
			fileHint:    "lib.auth.controller.ts",
		},
		{
			name:        "wrong format",
			title:       "Some other issue title",
			expectMatch: false,
		},
		{
			name:        "missing priority",
			title:       "[VulnTriage][ 95] CVE-2024-1234 in src/app.js",
			expectMatch: false,
		},
		{
			name:        "wrong scope brackets",
			title:       "[VulnTriage][critical 95] CVE-2024-1234 src/app.js",
			expectMatch: false,
		},
		{
			name:        "empty title",
			title:       "",
			expectMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hints := ParseTitle(tt.title)

			if tt.expectMatch {
				if hints.PriorityHint == "" {
					t.Errorf("expected match, got empty hints")
				}
				if hints.PriorityHint != tt.priority {
					t.Errorf("priority = %q, expected %q", hints.PriorityHint, tt.priority)
				}
				if tt.cve != "" && hints.CVE != tt.cve {
					t.Errorf("CVE = %q, expected %q", hints.CVE, tt.cve)
				}
				if tt.cwe != "" && hints.CWE != tt.cwe {
					t.Errorf("CWE = %q, expected %q", hints.CWE, tt.cwe)
				}
				if hints.FileHint != tt.fileHint {
					t.Errorf("FileHint = %q, expected %q", hints.FileHint, tt.fileHint)
				}
			} else {
				if hints.PriorityHint != "" {
					t.Errorf("expected no match, got hints %+v", hints)
				}
			}
		})
	}
}

func TestParseTitleHostileInput(t *testing.T) {
	tests := []struct {
		name  string
		title string
	}{
		{
			name:  "very long title with control chars",
			title: "[VulnTriage][critical 95] CVE-2024-1234 in " + string(rune(0x00)) + "src/file.js" + string(rune(0x01)),
		},
		{
			name:  "title with newline",
			title: "[VulnTriage][critical 95] CVE-2024-1234 in src/file.js\n[injected]",
		},
		{
			name:  "title with tab",
			title: "[VulnTriage][critical 95] CVE-2024-1234\tin src/file.js",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hints := ParseTitle(tt.title)
			// Should return empty hints without crashing, or partial match if structure is preserved
			_ = hints
		})
	}
}
