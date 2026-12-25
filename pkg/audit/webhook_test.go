package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestWebhookExporter_OnlyDeniesAndAuth(t *testing.T) {
	var (
		mu       sync.Mutex
		received []Record
		gotAuth  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var rec Record
		if err := json.Unmarshal(body, &rec); err != nil {
			t.Errorf("invalid webhook JSON: %v", err)
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		received = append(received, rec)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exp, err := NewWebhookExporter(WebhookOptions{
		URL:         srv.URL,
		BearerToken: "collector-secret",
		OnlyDenies:  true,
		QueueSize:   16,
	})
	if err != nil {
		t.Fatalf("NewWebhookExporter: %v", err)
	}

	var buf bytes.Buffer
	logger := NewLogger(&buf, "test-gw")
	logger.AddSink(exp)

	logger.Log(Record{Method: "tools/call", Tool: "read_file", Decision: DecisionAllow})
	logger.Log(Record{Method: "tools/call", Tool: "write_file", Target: ".git/hooks/pre-commit", Decision: DecisionDeny, Reason: "protected"})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := exp.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer collector-secret" {
		t.Errorf("expected Bearer collector-secret, got %q", gotAuth)
	}
	if len(received) != 1 || received[0].Decision != DecisionDeny {
		t.Fatalf("expected exactly 1 deny record forwarded, got: %+v", received)
	}
}
