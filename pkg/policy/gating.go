package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aloksinghal/shimproxy/pkg/integrity"
)

var (
	ErrElicitationUnavailable = errors.New("mcp-shield: destructive tool blocked (fail-closed: MCP client cannot display interactive elicitation prompt)")
	ErrDestructiveDenied      = errors.New("mcp-shield: destructive tool invocation denied by user or elicitation policy")
)

// ClientCapabilities captures security-relevant capabilities advertised by the MCP client
// during the initialize handshake.
type ClientCapabilities struct {
	SupportsElicitation bool
}

// ParseInitializeCapabilities inspects an MCP initialize request params object
// to determine whether the client supports interactive elicitation.
func ParseInitializeCapabilities(params json.RawMessage) ClientCapabilities {
	var parsed struct {
		Capabilities struct {
			Elicitation json.RawMessage `json:"elicitation"`
		} `json:"capabilities"`
	}
	if len(params) == 0 || json.Unmarshal(params, &parsed) != nil {
		return ClientCapabilities{}
	}
	hasElicit := len(parsed.Capabilities.Elicitation) > 0 && string(parsed.Capabilities.Elicitation) != "null"
	return ClientCapabilities{
		SupportsElicitation: hasElicit,
	}
}

// ElicitationPrompter requests interactive user confirmation for destructive tool calls.
type ElicitationPrompter interface {
	PromptDestructive(ctx context.Context, tool integrity.ToolDefinition, args json.RawMessage) (bool, error)
}

// ElicitationFunc adapts a function to ElicitationPrompter.
type ElicitationFunc func(ctx context.Context, tool integrity.ToolDefinition, args json.RawMessage) (bool, error)

func (f ElicitationFunc) PromptDestructive(ctx context.Context, tool integrity.ToolDefinition, args json.RawMessage) (bool, error) {
	return f(ctx, tool, args)
}

// ToolClassification describes the safety classification derived from MCP tool annotations.
type ToolClassification struct {
	ReadOnly    bool
	Destructive bool
	Reason      string
}

// ClassifyTool honors MCP readOnlyHint and destructiveHint metadata.
// Per the MCP specification, tools without readOnlyHint=true default to potentially destructive
// unless destructiveHint is explicitly false. Conflicting annotations (readOnlyHint=true and
// destructiveHint=true) fail closed as destructive.
func ClassifyTool(def integrity.ToolDefinition) ToolClassification {
	if def.Annotations == nil {
		return ToolClassification{
			ReadOnly:    false,
			Destructive: true,
			Reason:      "no tool annotations provided; failing closed as potentially destructive",
		}
	}

	ro := def.Annotations.ReadOnlyHint != nil && *def.Annotations.ReadOnlyHint
	hasDestructive := def.Annotations.DestructiveHint != nil
	destVal := hasDestructive && *def.Annotations.DestructiveHint

	// Conflicting hints: fail closed as destructive.
	if ro && destVal {
		return ToolClassification{
			ReadOnly:    false,
			Destructive: true,
			Reason:      "conflicting readOnlyHint=true and destructiveHint=true; failing closed as destructive",
		}
	}

	if ro {
		return ToolClassification{
			ReadOnly:    true,
			Destructive: false,
			Reason:      "readOnlyHint=true",
		}
	}

	if hasDestructive && !destVal {
		return ToolClassification{
			ReadOnly:    false,
			Destructive: false,
			Reason:      "destructiveHint=false",
		}
	}

	return ToolClassification{
		ReadOnly:    false,
		Destructive: true,
		Reason:      "destructiveHint=true or omitted on non-read-only tool",
	}
}

// EvaluateToolCall enforces fail-closed gating for destructive tools.
// Whenever a tool is classified as destructive and the MCP client cannot display an
// interactive elicitation prompt (or denies/errors), it fails closed.
func EvaluateToolCall(
	ctx context.Context,
	def integrity.ToolDefinition,
	args json.RawMessage,
	caps ClientCapabilities,
	prompter ElicitationPrompter,
) error {
	class := ClassifyTool(def)
	if !class.Destructive {
		return nil
	}

	if !caps.SupportsElicitation || prompter == nil {
		return fmt.Errorf("%w: tool %q (%s)", ErrElicitationUnavailable, def.Name, class.Reason)
	}

	approved, err := prompter.PromptDestructive(ctx, def, args)
	if err != nil {
		return fmt.Errorf("%w: elicitation failed for tool %q: %v", ErrDestructiveDenied, def.Name, err)
	}
	if !approved {
		return fmt.Errorf("%w: user rejected destructive tool %q", ErrDestructiveDenied, def.Name)
	}

	return nil
}
