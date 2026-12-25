package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// WebhookOptions configures asynchronous HTTP webhook export for audit records.
type WebhookOptions struct {
	URL        string
	BearerToken string
	OnlyDenies bool          // When true, only decision=="deny" records are forwarded (e.g., for Slack alerts).
	QueueSize  int           // Bounded buffer capacity (default 256).
	Timeout    time.Duration // Per-request HTTP timeout (default 5s).
	HTTPClient *http.Client
}

// WebhookExporter asynchronously POSTs audit records as JSON to a remote collector
// or Slack-compatible webhook without blocking MCP proxy traffic.
type WebhookExporter struct {
	url        string
	token      string
	onlyDenies bool
	client     *http.Client
	ch         chan Record
	done       chan struct{}
	closeOnce  sync.Once
	dropped    atomic.Uint64
}

// NewWebhookExporter validates opts and starts a background sender goroutine.
func NewWebhookExporter(opts WebhookOptions) (*WebhookExporter, error) {
	if opts.URL == "" {
		return nil, fmt.Errorf("mcp-shield: webhook URL cannot be empty")
	}
	qSize := opts.QueueSize
	if qSize <= 0 {
		qSize = 256
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	w := &WebhookExporter{
		url:        opts.URL,
		token:      opts.BearerToken,
		onlyDenies: opts.OnlyDenies,
		client:     client,
		ch:         make(chan Record, qSize),
		done:       make(chan struct{}),
	}
	go w.loop()
	return w, nil
}

// Emit enqueues rec without blocking. If the bounded queue is full, the record
// is dropped and counted so proxy latency stays unaffected.
func (w *WebhookExporter) Emit(rec Record) {
	if w == nil {
		return
	}
	if w.onlyDenies && rec.Decision != DecisionDeny {
		return
	}
	select {
	case w.ch <- rec:
	default:
		w.dropped.Add(1)
	}
}

// Dropped returns the number of records dropped due to queue saturation.
func (w *WebhookExporter) Dropped() uint64 {
	return w.dropped.Load()
}

// Close drains pending records until ctx expires or the queue is empty.
func (w *WebhookExporter) Close(ctx context.Context) error {
	w.closeOnce.Do(func() { close(w.ch) })
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *WebhookExporter) loop() {
	defer close(w.done)
	for rec := range w.ch {
		payload, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, w.url, bytes.NewReader(payload))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if w.token != "" {
			req.Header.Set("Authorization", "Bearer "+w.token)
		}
		resp, err := w.client.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}
