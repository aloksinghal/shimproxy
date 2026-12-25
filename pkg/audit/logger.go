package audit

import (
	"context"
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

// Identity captures the authenticated caller attached to a request context.
type Identity struct {
	Subject string   `json:"subject,omitempty"`
	Email   string   `json:"email,omitempty"`
	Roles   []string `json:"roles,omitempty"`
}

type identityContextKey struct{}

// WithIdentity returns a copy of ctx carrying the authenticated caller identity.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityContextKey{}, id)
}

// IdentityFromContext extracts the authenticated caller identity if present.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return Identity{}, false
	}
	id, ok := ctx.Value(identityContextKey{}).(Identity)
	return id, ok
}

// Record is a single structured JSON audit event emitted by mcp-shield.
type Record struct {
	Timestamp string   `json:"timestamp"`
	ServerTag string   `json:"server_tag,omitempty"`
	Principal string   `json:"principal,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	RequestID any      `json:"request_id,omitempty"`
	Method    string   `json:"method"`
	Tool      string   `json:"tool,omitempty"`
	Target    string   `json:"target,omitempty"`
	Decision  Decision `json:"decision"`
	Reason    string   `json:"reason,omitempty"`
	ToolHash  string   `json:"tool_hash,omitempty"`
}

// Sink receives structured audit records emitted by Logger.
type Sink interface {
	Emit(rec Record)
}

// Logger writes thread-safe NDJSON structured audit records.
type Logger struct {
	mu     sync.Mutex
	writer io.Writer
	syncer interface{ Sync() error }
	tag    string
	sinks  []Sink
}

// AddSink registers an additional audit sink (e.g., WebhookExporter).
func (l *Logger) AddSink(s Sink) {
	if l == nil || s == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sinks = append(l.sinks, s)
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
	if l == nil {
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
	if l.writer != nil {
		_, _ = l.writer.Write(line)
		if l.syncer != nil {
			_ = l.syncer.Sync()
		}
	}
	sinks := make([]Sink, len(l.sinks))
	copy(sinks, l.sinks)
	l.mu.Unlock()

	for _, s := range sinks {
		s.Emit(rec)
	}
}
