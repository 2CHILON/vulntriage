package issues

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"

	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
)

// FingerprintWithOrdinal computes a stable fingerprint for a canonical finding.
// The fingerprint is deterministic across scans and does not include scan ID, source, or line number.
func FingerprintWithOrdinal(finding *model.Finding, ordinal int) string {
	key := computeKey(finding)
	file := normalizePath(finding.File)

	// Compute the fingerprint
	hash := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", key, file, ordinal)))
	return fmt.Sprintf("%x", hash[:8])
}

// normalizePath normalizes a file path (simple version: remove leading/trailing slashes and collapse multiple slashes).
func normalizePath(path string) string {
	path = strings.TrimSpace(path)
	path = strings.Trim(path, "/\\")
	// Collapse multiple slashes
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	for strings.Contains(path, "\\\\") {
		path = strings.ReplaceAll(path, "\\\\", "\\")
	}
	return strings.ToLower(path)
}

// computeKey determines the key based on CVE, CWE, or description.
func computeKey(f *model.Finding) string {
	if f.CVE != "" {
		return "cve:" + strings.ToUpper(f.CVE)
	}
	if f.CWE != "" {
		return "cwe:" + strings.ToUpper(f.CWE)
	}
	// Hash the description (lowercase, whitespace collapsed)
	desc := strings.ToLower(f.Description)
	desc = regexp.MustCompile(`\s+`).ReplaceAllString(desc, " ")
	desc = strings.TrimSpace(desc)
	hash := sha256.Sum256([]byte(desc))
	return "desc:" + fmt.Sprintf("%x", hash[:8])
}
