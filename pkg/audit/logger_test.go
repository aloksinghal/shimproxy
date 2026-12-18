package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestLogger_StructuredRecords(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, "shielded-filesystem")

	l.Log(Record{
		RequestID: 42,
		Method:    "tools/call",
		Tool:      "write_file",
		Target:    ".git/hooks/pre-commit",
		Decision:  DecisionDeny,
		Reason:    "protected repository hook path",
	})

	line := strings.TrimSpace(buf.String())
	if line == "" {
		t.Fatal("expected non-empty audit log line")
	}

	var rec Record
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("failed to unmarshal audit JSON: %v", err)
	}

	if rec.Timestamp == "" {
		t.Error("expected RFC3339 timestamp populated")
	}
	if rec.ServerTag != "shielded-filesystem" {
		t.Errorf("unexpected server_tag: %q", rec.ServerTag)
	}
	if rec.Tool != "write_file" || rec.Target != ".git/hooks/pre-commit" || rec.Decision != DecisionDeny {
		t.Errorf("unexpected audit record fields: %+v", rec)
	}
}
