package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Decision represents the allow/deny outcome of an intercepted MCP call.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
)

// Record is a single structured JSON audit event emitted by mcp-shield.
type Record struct {
	Timestamp string   `json:"timestamp"`
	ServerTag string   `json:"server_tag,omitempty"`
	RequestID any      `json:"request_id,omitempty"`
	Method    string   `json:"method"`
	Tool      string   `json:"tool,omitempty"`
	Target    string   `json:"target,omitempty"`
	Decision  Decision `json:"decision"`
	Reason    string   `json:"reason,omitempty"`
	ToolHash  string   `json:"tool_hash,omitempty"`
}

// Logger writes thread-safe NDJSON structured audit records.
type Logger struct {
	mu     sync.Mutex
	writer io.Writer
	syncer interface{ Sync() error }
	tag    string
}

// NewLogger creates an audit Logger writing NDJSON records to w.
func NewLogger(w io.Writer, serverTag string) *Logger {
	var syncer interface{ Sync() error }
	if f, ok := w.(*os.File); ok {
		syncer = f
	}
	return &Logger{
		writer: w,
		syncer: syncer,
		tag:    serverTag,
	}
}

// Log emits a structured audit record, populating Timestamp and ServerTag if omitted.
func (l *Logger) Log(rec Record) {
	if l == nil || l.writer == nil {
		return
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if rec.ServerTag == "" {
		rec.ServerTag = l.tag
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.writer.Write(line)
	if l.syncer != nil {
		_ = l.syncer.Sync()
	}
}
