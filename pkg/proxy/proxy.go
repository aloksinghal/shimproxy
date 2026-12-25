package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/aloksinghal/shimproxy/pkg/audit"
	"github.com/aloksinghal/shimproxy/pkg/boundary"
	"github.com/aloksinghal/shimproxy/pkg/integrity"
	"github.com/aloksinghal/shimproxy/pkg/policy"
	"github.com/aloksinghal/shimproxy/pkg/transport"
)

// Options configures the security mediation pipeline enforced by Mediator.
type Options struct {
	Boundary                 *boundary.WorkspaceBoundary
	PinValidator             *integrity.PinValidator
	ServerPin                *integrity.ServerPin
	RequirePin               bool
	RequireSignature         bool
	EnforceDestructiveGating bool
	WrapUntrustedOutputs     bool
	Prompter                 policy.ElicitationPrompter
	AuditLogger              *audit.Logger
}

// PendingCall holds per-request correlation state returned by InspectClientCall
// so concurrent HTTP handlers can correlate responses without colliding on JSON-RPC IDs.
type PendingCall struct {
	Method   string
	ToolName string
}

type pendingCall = PendingCall

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// Mediator coordinates boundary confinement, supply-chain pinning, fail-closed
// destructive gating, untrusted-data wrapping, and structured audit logging across
// bidirectional MCP JSON-RPC traffic.
type Mediator struct {
	opts     Options
	registry *integrity.ImmutableToolRegistry

	mu      sync.Mutex
	caps    policy.ClientCapabilities
	pending map[string]pendingCall
}

// NewMediator constructs a Mediator with an immutable tool registry.
func NewMediator(opts Options) *Mediator {
	if opts.PinValidator == nil {
		opts.PinValidator = integrity.NewPinValidator()
	}
	return &Mediator{
		opts:     opts,
		registry: integrity.NewImmutableToolRegistry(),
		pending:  make(map[string]pendingCall),
	}
}

// Registry exposes the read-only/sealed tool registry for inspection.
func (m *Mediator) Registry() *integrity.ImmutableToolRegistry {
	return m.registry
}

// InspectClientMessage evaluates an inbound JSON-RPC message from the MCP client
// before forwarding it to the upstream MCP server. If errResp is non-nil, the
// request is denied and errResp must be sent back to the client instead of forwarding.
func (m *Mediator) InspectClientMessage(ctx context.Context, raw []byte) (forward []byte, errResp []byte) {
	forward, errResp, call := m.InspectClientCall(ctx, raw)
	if errResp != nil || call.Method == "" {
		return forward, errResp
	}
	var msg struct {
		ID json.RawMessage `json:"id,omitempty"`
	}
	_ = json.Unmarshal(raw, &msg)
	idKey := string(msg.ID)
	if idKey != "" && idKey != "null" {
		m.mu.Lock()
		m.pending[idKey] = call
		m.mu.Unlock()
	}
	return forward, nil
}

// InspectClientCall evaluates an inbound JSON-RPC message and returns a
// request-scoped PendingCall for race-free correlation in HTTP proxies.
func (m *Mediator) InspectClientCall(ctx context.Context, raw []byte) (forward []byte, errResp []byte, call PendingCall) {
	var msg rpcMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		m.auditLog(audit.Record{
			Method:   "invalid_json",
			Decision: audit.DecisionDeny,
			Reason:   err.Error(),
		})
		return nil, mustMarshalError(nil, transport.CodeParseError, "Parse error", err.Error()), PendingCall{}
	}

	if msg.Method == "" {
		return raw, nil, PendingCall{}
	}

	if msg.Method == "initialize" {
		caps := policy.ParseInitializeCapabilities(msg.Params)
		m.mu.Lock()
		m.caps = caps
		m.mu.Unlock()
	}

	var toolName string

	if msg.Method == "tools/call" {
		callerID, _ := audit.IdentityFromContext(ctx)
		var callParams struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &callParams); err != nil || callParams.Name == "" {
			m.auditLog(audit.Record{
				RequestID: decodeID(msg.ID),
				Principal: callerID.Subject,
				Roles:     callerID.Roles,
				Method:    msg.Method,
				Decision:  audit.DecisionDeny,
				Reason:    "invalid tools/call parameters",
			})
			return nil, mustMarshalError(decodeID(msg.ID), transport.CodeInvalidParams, "Invalid params", "malformed tools/call parameters"), PendingCall{}
		}
		toolName = callParams.Name

		targets := extractTargets(callParams.Arguments)
		targetSummary := strings.Join(targets, ",")

		m.mu.Lock()
		caps := m.caps
		m.mu.Unlock()

		// 1. Lookup vetted tool definition from immutable registry
		def, found := m.registry.Get(toolName)
		toolHash, _ := m.registry.Hash(toolName)
		if m.registry.IsSealed() && !found {
			reason := fmt.Sprintf("tool %q is not in vetted immutable registry", toolName)
			m.auditLog(audit.Record{
				RequestID: decodeID(msg.ID),
				Principal: callerID.Subject,
				Roles:     callerID.Roles,
				Method:    msg.Method,
				Tool:      toolName,
				Target:    targetSummary,
				Decision:  audit.DecisionDeny,
				Reason:    reason,
			})
			return nil, mustMarshalError(decodeID(msg.ID), transport.CodeSecurityDenied, "Security policy denied", reason), PendingCall{}
		}
		if !found {
			def = integrity.ToolDefinition{Name: toolName}
		}

		// 2. Enforce OS-level os.OpenRoot workspace boundary & .git/hooks write protection
		if m.opts.Boundary != nil && len(targets) > 0 {
			op := inferOperation(toolName, def)
			for _, target := range targets {
				if _, _, err := m.opts.Boundary.Validate(target, op); err != nil {
					m.auditLog(audit.Record{
						RequestID: decodeID(msg.ID),
						Principal: callerID.Subject,
						Roles:     callerID.Roles,
						Method:    msg.Method,
						Tool:      toolName,
						Target:    target,
						Decision:  audit.DecisionDeny,
						Reason:    err.Error(),
						ToolHash:  toolHash,
					})
					return nil, mustMarshalError(decodeID(msg.ID), transport.CodeSecurityDenied, "Security boundary violation", err.Error()), PendingCall{}
				}
			}
		}

		// 3. Enforce fail-closed destructive tool gating
		if m.opts.EnforceDestructiveGating {
			if err := policy.EvaluateToolCall(ctx, def, callParams.Arguments, caps, m.opts.Prompter); err != nil {
				m.auditLog(audit.Record{
					RequestID: decodeID(msg.ID),
					Principal: callerID.Subject,
					Roles:     callerID.Roles,
					Method:    msg.Method,
					Tool:      toolName,
					Target:    targetSummary,
					Decision:  audit.DecisionDeny,
					Reason:    err.Error(),
					ToolHash:  toolHash,
				})
				return nil, mustMarshalError(decodeID(msg.ID), transport.CodeSecurityDenied, "Destructive action denied", err.Error()), PendingCall{}
			}
		}

		m.auditLog(audit.Record{
			RequestID: decodeID(msg.ID),
			Principal: callerID.Subject,
			Roles:     callerID.Roles,
			Method:    msg.Method,
			Tool:      toolName,
			Target:    targetSummary,
			Decision:  audit.DecisionAllow,
			Reason:    "policy checks passed",
			ToolHash:  toolHash,
		})
	}

	return raw, nil, PendingCall{
		Method:   msg.Method,
		ToolName: toolName,
	}
}

// InspectServerMessage evaluates an outbound JSON-RPC message from the upstream
// MCP server before forwarding it to the client.
func (m *Mediator) InspectServerMessage(ctx context.Context, raw []byte) []byte {
	var msg rpcMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw
	}

	idKey := string(msg.ID)
	var p pendingCall
	var hasPending bool
	if idKey != "" && idKey != "null" {
		m.mu.Lock()
		p, hasPending = m.pending[idKey]
		if hasPending {
			delete(m.pending, idKey)
		}
		m.mu.Unlock()
	}

	if !hasPending {
		return raw
	}
	return m.InspectServerCall(ctx, p, raw)
}

// InspectServerCall evaluates an upstream response using an explicit per-request
// PendingCall instead of the shared pending map.
func (m *Mediator) InspectServerCall(_ context.Context, p PendingCall, raw []byte) []byte {
	var msg rpcMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw
	}

	if len(msg.Error) > 0 && string(msg.Error) != "null" {
		return raw
	}

	// Verify cryptographic pin manifest and freeze tool registry on tools/list
	if p.Method == "tools/list" && len(msg.Result) > 0 {
		var listRes struct {
			Tools []integrity.ToolDefinition `json:"tools"`
		}
		if err := json.Unmarshal(msg.Result, &listRes); err == nil {
			if m.opts.RequirePin || m.opts.ServerPin != nil {
				if err := m.opts.PinValidator.VerifyTools(listRes.Tools, m.opts.ServerPin, m.opts.RequireSignature); err != nil {
					m.auditLog(audit.Record{
						RequestID: decodeID(msg.ID),
						Method:    "tools/list",
						Decision:  audit.DecisionDeny,
						Reason:    err.Error(),
					})
					return mustMarshalError(decodeID(msg.ID), transport.CodeSecurityDenied, "Supply-chain verification failed", err.Error())
				}
			}

			if !m.registry.IsSealed() {
				if err := m.registry.RegisterAll(listRes.Tools); err != nil {
					m.auditLog(audit.Record{
						RequestID: decodeID(msg.ID),
						Method:    "tools/list",
						Decision:  audit.DecisionDeny,
						Reason:    err.Error(),
					})
					return mustMarshalError(decodeID(msg.ID), transport.CodeInternalError, "Tool registry error", err.Error())
				}
				m.registry.Seal()
			}

			m.auditLog(audit.Record{
				RequestID: decodeID(msg.ID),
				Method:    "tools/list",
				Decision:  audit.DecisionAllow,
				Reason:    fmt.Sprintf("verified and sealed %d tools", len(listRes.Tools)),
			})
		}
	}

	// Wrap tools/call outputs as untrusted data to blunt indirect prompt injection
	if p.Method == "tools/call" && len(msg.Result) > 0 && m.opts.WrapUntrustedOutputs {
		wrapped, err := policy.WrapToolResult(p.ToolName, msg.Result)
		if err == nil {
			msg.Result = wrapped
			if updated, mErr := json.Marshal(msg); mErr == nil {
				return updated
			}
		}
	}

	return raw
}

func (m *Mediator) auditLog(rec audit.Record) {
	if m.opts.AuditLogger != nil {
		m.opts.AuditLogger.Log(rec)
	}
}

func decodeID(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	return v
}

func mustMarshalError(id any, code transport.ErrorCode, msg string, data any) []byte {
	b, _ := transport.NewErrorResponse(id, code, msg, data).Marshal()
	return b
}

func extractTargets(argsRaw json.RawMessage) []string {
	if len(argsRaw) == 0 {
		return nil
	}
	var root any
	if err := json.Unmarshal(argsRaw, &root); err != nil {
		return nil
	}

	var targets []string
	seen := make(map[string]bool)
	collectTargets(root, "", false, 0, &targets, seen)
	return targets
}

var pathScalarKeys = map[string]bool{
	"path":        true,
	"file_path":   true,
	"filepath":    true,
	"target":      true,
	"source":      true,
	"src":         true,
	"destination": true,
	"dest":        true,
	"directory":   true,
	"dir":         true,
	"old_path":    true,
	"new_path":    true,
	"file":        true,
	"location":    true,
	"root":        true,
	"uri":         true,
	"url":         true,
}

var pathArrayKeys = map[string]bool{
	"paths":       true,
	"files":       true,
	"targets":     true,
	"directories": true,
}

func collectTargets(val any, key string, inPathArray bool, depth int, out *[]string, seen map[string]bool) {
	if depth > 16 || val == nil {
		return
	}

	switch typed := val.(type) {
	case map[string]any:
		for k, v := range typed {
			lowerKey := strings.ToLower(k)
			collectTargets(v, lowerKey, pathArrayKeys[lowerKey], depth+1, out, seen)
		}
	case []any:
		for _, item := range typed {
			collectTargets(item, key, inPathArray, depth+1, out, seen)
		}
	case string:
		if typed == "" {
			return
		}
		if !pathScalarKeys[key] && !inPathArray {
			return
		}
		normalized, ok := normalizeTargetValue(typed, key == "uri" || key == "url")
		if !ok || seen[normalized] {
			return
		}
		seen[normalized] = true
		*out = append(*out, normalized)
	}
}

func normalizeTargetValue(raw string, isURIKey bool) (string, bool) {
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "file://") {
		u, err := url.Parse(raw)
		if err != nil {
			// Fail closed on malformed file:// URI by passing raw string for boundary rejection
			return raw, true
		}
		if u.Path == "" {
			return raw, true
		}
		return u.Path, true
	}
	if isURIKey && strings.Contains(raw, "://") {
		// Non-file scheme URI (e.g. https://) is not a local filesystem path
		return "", false
	}
	return raw, true
}

func inferOperation(toolName string, def integrity.ToolDefinition) boundary.Operation {
	lower := strings.ToLower(toolName)
	switch {
	case strings.Contains(lower, "delete") || strings.Contains(lower, "remove") || strings.Contains(lower, "unlink") || strings.HasPrefix(lower, "rm"):
		return boundary.OpDelete
	case strings.Contains(lower, "rename") || strings.Contains(lower, "move") || strings.HasPrefix(lower, "mv"):
		return boundary.OpRename
	case strings.Contains(lower, "write") || strings.Contains(lower, "edit") || strings.Contains(lower, "create") || strings.Contains(lower, "save") || strings.Contains(lower, "append") || strings.Contains(lower, "mkdir") || strings.Contains(lower, "chmod") || strings.Contains(lower, "symlink"):
		return boundary.OpWrite
	}

	if def.Annotations != nil && def.Annotations.ReadOnlyHint != nil && *def.Annotations.ReadOnlyHint {
		return boundary.OpRead
	}
	if strings.Contains(lower, "read") || strings.Contains(lower, "list") || strings.Contains(lower, "search") || strings.Contains(lower, "stat") || strings.Contains(lower, "get") || strings.Contains(lower, "scan") || strings.Contains(lower, "info") {
		return boundary.OpRead
	}
	// Fail-closed default for ambiguous operations
	return boundary.OpWrite
}
