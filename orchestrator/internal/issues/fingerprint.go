package issues

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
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

// FingerprintsForFindings returns findingID -> fingerprint for the canonical findings
// of one scan. Findings sharing the same key and normalized file get ordinals 0, 1, 2...
// ordered by line, then by ID, so the result does not depend on input order.
func FingerprintsForFindings(findings []*model.Finding) map[string]string {
	groups := make(map[string][]*model.Finding)
	for _, f := range findings {
		if f == nil {
			continue
		}
		k := computeKey(f) + "|" + normalizePath(f.File)
		groups[k] = append(groups[k], f)
	}
	out := make(map[string]string, len(findings))
	for _, list := range groups {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Line != list[j].Line {
				return list[i].Line < list[j].Line
			}
			return list[i].ID < list[j].ID
		})
		for i, f := range list {
			out[f.ID] = FingerprintWithOrdinal(f, i)
		}
	}
	return out
}