package policy

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/integrity"
)

func TestElicitationBridge_AcceptDeclineAndTimeout(t *testing.T) {
	var bridge *ElicitationBridge

	// 1. Accept with confirm=true
	bridge = NewElicitationBridge(func(_ context.Context, payload []byte) error {
		var req struct {
			ID     string `json:"id"`
			Method string `json:"method"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Errorf("invalid elicitation request: %v", err)
		}
		if req.Method != "elicitation/create" {
			t.Errorf("expected elicitation/create, got %q", req.Method)
		}
		go func() {
			consumed := bridge.ResolveResponse([]byte(`{"jsonrpc":"2.0","id":"` + req.ID + `","result":{"action":"accept","content":{"confirm":true}}}`))
			if !consumed {
				t.Errorf("expected response consumed by bridge")
			}
		}()
		return nil
	}, 2*time.Second)

	approved, err := bridge.PromptDestructive(context.Background(), integrity.ToolDefinition{Name: "delete_file"}, json.RawMessage(`{"path":"a.txt"}`))
	if err != nil || !approved {
		t.Fatalf("expected approval, got approved=%v err=%v", approved, err)
	}

	// 2. Decline fails closed
	bridge = NewElicitationBridge(func(_ context.Context, payload []byte) error {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(payload, &req)
		go func() {
			bridge.ResolveResponse([]byte(`{"jsonrpc":"2.0","id":"` + req.ID + `","result":{"action":"decline"}}`))
		}()
		return nil
	}, 2*time.Second)

	approved, err = bridge.PromptDestructive(context.Background(), integrity.ToolDefinition{Name: "delete_file"}, json.RawMessage(`{"path":"a.txt"}`))
	if err != nil || approved {
		t.Fatalf("expected denial, got approved=%v err=%v", approved, err)
	}

	// 3. Timeout fails closed
	bridge = NewElicitationBridge(func(_ context.Context, _ []byte) error {
		return nil
	}, 50*time.Millisecond)

	approved, err = bridge.PromptDestructive(context.Background(), integrity.ToolDefinition{Name: "delete_file"}, json.RawMessage(`{}`))
	if err == nil || approved {
		t.Fatalf("expected timeout denial, got approved=%v err=%v", approved, err)
	}
}
