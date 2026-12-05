package feedback

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	// markerRegex matches the first occurrence of <!-- vulntriage:fp=<16 lowercase hex chars> -->
	markerRegex = regexp.MustCompile(`<!--\s*vulntriage:fp=([0-9a-f]{16})\s*-->`)

	// titleRegex extracts priority, score, identifier, and file from the issue title format.
	// Expected format: [VulnTriage][<priority> <score>] <identifier> in <file>
	// priority: critical|high|medium|low
	// score: 1-3 digits
	// identifier: CVE-\d{4}-\d{4,} or CWE-\d+ or "finding"
	// file: [A-Za-z0-9._/-] characters, at most 60 chars
	titleRegex = regexp.MustCompile(`^\[VulnTriage\]\[(critical|high|medium|low)\s+(\d{1,3})\]\s+((CVE-\d{4}-\d{4,}|CWE-\d+|finding))\s+in\s+([A-Za-z0-9./_-]{1,60})$`)
)

// ParseMarker extracts the fingerprint from the first HTML comment marker in the body.
// Returns the 16-character hex fingerprint, or "" if no valid marker found.
// Ignores any forged second markers (only the first match is used).
func ParseMarker(body string) string {
	if body == "" {
		return ""
	}
	matches := markerRegex.FindStringSubmatch(body)
	if len(matches) > 1 {
		return matches[1]
	}
	return ""
}

// TitleHints represents extracted hints from a parsed issue title.
type TitleHints struct {
	PriorityHint string // critical, high, medium, low, or ""
	Score        string // 1-3 digit string, or ""
	CVE          string // CVE-yyyy-nnnn format, or ""
	CWE          string // CWE-nnn format, or ""
	FileHint     string // file path, sanitized to [A-Za-z0-9._/-], or ""
}

// ParseTitle extracts priority, score, identifier, and file hints from an issue title.
// A title that does not match the strict regex returns empty hints without error.
// Control characters and newlines are stripped from the result.
func ParseTitle(title string) TitleHints {
	hints := TitleHints{}
	if title == "" {
		return hints
	}

	// Strip control characters before matching
	title = stripControlChars(title)

	matches := titleRegex.FindStringSubmatch(title)
	if len(matches) < 6 {
		return hints
	}

	hints.PriorityHint = matches[1]
	hints.Score = matches[2]

	identifier := matches[3]
	if strings.HasPrefix(identifier, "CVE-") {
		hints.CVE = identifier
	} else if strings.HasPrefix(identifier, "CWE-") {
		hints.CWE = identifier
	}

	hints.FileHint = matches[5]

	return hints
}

// stripControlChars removes control characters and newlines from a string.
func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1 // Drop control characters
		}
		return r
	}, s)
}
