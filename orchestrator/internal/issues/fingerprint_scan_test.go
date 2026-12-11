package issues

import (
	"testing"

	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
)

func TestFingerprintsForFindings(t *testing.T) {
	a := &model.Finding{ID: "b", CVE: "CVE-2024-1", File: "app/x.go", Line: 20}
	b := &model.Finding{ID: "a", CVE: "CVE-2024-1", File: "app/x.go", Line: 10}
	c := &model.Finding{ID: "c", CVE: "CVE-2024-2", File: "app/x.go", Line: 5}

	m1 := FingerprintsForFindings([]*model.Finding{a, b, c})
	m2 := FingerprintsForFindings([]*model.Finding{c, b, a})

	for id, fp := range m1 {
		if m2[id] != fp {
			t.Errorf("fingerprint for %s depends on input order", id)
		}
	}
	if m1["a"] != FingerprintWithOrdinal(b, 0) || m1["b"] != FingerprintWithOrdinal(a, 1) {
		t.Error("ordinals must follow line order: line 10 is 0, line 20 is 1")
	}
	if m1["a"] == m1["b"] || m1["a"] == m1["c"] || m1["b"] == m1["c"] {
		t.Error("fingerprints must be distinct")
	}
}