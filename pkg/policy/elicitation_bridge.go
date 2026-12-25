package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/integrity"
)

const elicitationIDPrefix = "mcp-shield-elicit-"

// ElicitationBridge implements ElicitationPrompter by sending MCP
// elicitation/create requests back to the client and awaiting responses.
type ElicitationBridge struct {
	sendFn  func(ctx context.Context, payload []byte) error
	timeout time.Duration

	seq     atomic.Uint64
	mu      sync.Mutex
	pending map[string]chan json.RawMessage
}

// NewElicitationBridge creates a bridge writing elicitation/create requests via sendFn.
func NewElicitationBridge(sendFn func(ctx context.Context, payload []byte) error, timeout time.Duration) *ElicitationBridge {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &ElicitationBridge{
		sendFn:  sendFn,
		timeout: timeout,
		pending: make(map[string]chan json.RawMessage),
	}
}

// PromptDestructive sends an elicitation/create request to the client and returns true
// only when the client replies with action=="accept" (and confirm!=false).
func (b *ElicitationBridge) PromptDestructive(ctx context.Context, tool integrity.ToolDefinition, args json.RawMessage) (bool, error) {
	if b == nil || b.sendFn == nil {
		return false, ErrElicitationUnavailable
	}

	reqID := fmt.Sprintf("%s%d", elicitationIDPrefix, b.seq.Add(1))
	msg := fmt.Sprintf("Approve destructive MCP tool %q with arguments: %s", tool.Name, truncateForPrompt(string(args), 240))

	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  "elicitation/create",
		"params": map[string]any{
			"message": msg,
			"requestedSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"confirm": map[string]any{
						"type":  "boolean",
						"title": "Allow this destructive action?",
					},
				},
				"required": []string{"confirm"},
			},
		},
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return false, err
	}

	ch := make(chan json.RawMessage, 1)
	b.mu.Lock()
	b.pending[reqID] = ch
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pending, reqID)
		b.mu.Unlock()
	}()

	if err := b.sendFn(ctx, payload); err != nil {
		return false, fmt.Errorf("failed sending elicitation/create: %w", err)
	}

	timer := time.NewTimer(b.timeout)
	defer timer.Stop()

	select {
	case respRaw := <-ch:
		return parseElicitationApproval(respRaw), nil
	case <-ctx.Done():
		return false, ctx.Err()
	case <-timer.C:
		return false, fmt.Errorf("elicitation timed out after %s", b.timeout)
	}
}

// ResolveResponse intercepts client responses belonging to pending mcp-shield
// elicitation/create requests. Returns true if raw was consumed by the bridge.
func (b *ElicitationBridge) ResolveResponse(raw []byte) bool {
	if b == nil {
		return false
	}
	var env struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || !strings.HasPrefix(env.ID, elicitationIDPrefix) {
		return false
	}

	b.mu.Lock()
	ch, ok := b.pending[env.ID]
	b.mu.Unlock()
	if !ok {
		return true
	}

	cp := make(json.RawMessage, len(raw))
	copy(cp, raw)
	select {
	case ch <- cp:
	default:
	}
	return true
}

func parseElicitationApproval(raw json.RawMessage) bool {
	var resp struct {
		Result struct {
			Action  string `json:"action"`
			Content struct {
				Confirm *bool `json:"confirm"`
			} `json:"content"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return false
	}
	if len(resp.Error) > 0 && string(resp.Error) != "null" {
		return false
	}
	if resp.Result.Action != "accept" {
		return false
	}
	if resp.Result.Content.Confirm != nil && !*resp.Result.Content.Confirm {
		return false
	}
	return true
}

func truncateForPrompt(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
