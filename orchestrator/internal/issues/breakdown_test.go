package issues

import (
	"encoding/json"
	"testing"

	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

func TestToBreakdownAcceptsDecodedJSONMap(t *testing.T) {
	raw, err := json.Marshal(scoring.Breakdown{})
	if err != nil {
		t.Fatal(err)
	}
	var asMap map[string]interface{}
	if err := json.Unmarshal(raw, &asMap); err != nil {
		t.Fatal(err)
	}

	inputs := map[string]interface{}{
		"typed pointer": &scoring.Breakdown{},
		"typed value":   scoring.Breakdown{},
		"decoded map":   asMap, // what Postgres JSONB returns
		"raw bytes":     raw,
		"raw message":   json.RawMessage(raw),
		"string":        string(raw),
	}
	for name, in := range inputs {
		got, err := toBreakdown(in)
		if err != nil || got == nil {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
	if _, err := toBreakdown(nil); err == nil {
		t.Error("nil input must return an error, not panic")
	}
}
