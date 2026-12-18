package integrity

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

var (
	ErrPinMismatch         = errors.New("mcp-shield: cryptographic pin mismatch (possible supply-chain tampering or rug pull)")
	ErrMissingPin          = errors.New("mcp-shield: missing cryptographic pin manifest")
	ErrUntrustedToolUpdate = errors.New("mcp-shield: unpinned or silently modified tool definition rejected (fail-closed)")
)

// ToolAnnotations models MCP tool metadata hints used for gating and pinning.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// ToolDefinition models an MCP tool declaration returned by tools/list.
type ToolDefinition struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	InputSchema json.RawMessage  `json:"inputSchema,omitempty"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// Clone returns a deep copy of the ToolDefinition so callers cannot mutate
// pinned runtime definitions.
func (d ToolDefinition) Clone() ToolDefinition {
	out := ToolDefinition{
		Name:        d.Name,
		Description: d.Description,
	}
	if len(d.InputSchema) > 0 {
		out.InputSchema = make(json.RawMessage, len(d.InputSchema))
		copy(out.InputSchema, d.InputSchema)
	}
	if d.Annotations != nil {
		ann := *d.Annotations
		if d.Annotations.ReadOnlyHint != nil {
			v := *d.Annotations.ReadOnlyHint
			ann.ReadOnlyHint = &v
		}
		if d.Annotations.DestructiveHint != nil {
			v := *d.Annotations.DestructiveHint
			ann.DestructiveHint = &v
		}
		if d.Annotations.IdempotentHint != nil {
			v := *d.Annotations.IdempotentHint
			ann.IdempotentHint = &v
		}
		if d.Annotations.OpenWorldHint != nil {
			v := *d.Annotations.OpenWorldHint
			ann.OpenWorldHint = &v
		}
		out.Annotations = &ann
	}
	return out
}

// CanonicalBytes serializes the tool definition deterministically for hashing and signing.
func (d ToolDefinition) CanonicalBytes() ([]byte, error) {
	var normalizedSchema any
	if len(d.InputSchema) > 0 {
		if err := json.Unmarshal(d.InputSchema, &normalizedSchema); err != nil {
			return nil, fmt.Errorf("invalid inputSchema JSON for tool %q: %w", d.Name, err)
		}
	}

	canonical := struct {
		Name        string           `json:"name"`
		Description string           `json:"description"`
		InputSchema any              `json:"inputSchema,omitempty"`
		Annotations *ToolAnnotations `json:"annotations,omitempty"`
	}{
		Name:        d.Name,
		Description: d.Description,
		InputSchema: normalizedSchema,
		Annotations: d.Annotations,
	}
	return json.Marshal(canonical)
}

// CanonicalHash returns the SHA-256 hex digest of the canonical tool definition.
func (d ToolDefinition) CanonicalHash() (string, error) {
	b, err := d.CanonicalBytes()
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// ToolPin binds a tool name to its vetted SHA-256 hash and optional asymmetric signature.
type ToolPin struct {
	SHA256    string `json:"sha256"`
	Algorithm string `json:"algorithm,omitempty"`
	Signature []byte `json:"signature,omitempty"`
}

// ServerPin binds an MCP server binary and its vetted toolset to cryptographic pins.
type ServerPin struct {
	ServerName   string             `json:"serverName"`
	BinaryPath   string             `json:"binaryPath,omitempty"`
	BinarySHA256 string             `json:"binarySha256,omitempty"`
	Tools        map[string]ToolPin `json:"tools"`
	Algorithm    string             `json:"algorithm,omitempty"`
	Signature    []byte             `json:"signature,omitempty"`
}

// CanonicalPayload returns the deterministic byte representation of ServerPin
// excluding the outer Signature/Algorithm fields for manifest signing.
func (p *ServerPin) CanonicalPayload() ([]byte, error) {
	type kv struct {
		Name string  `json:"name"`
		Pin  ToolPin `json:"pin"`
	}
	names := make([]string, 0, len(p.Tools))
	for name := range p.Tools {
		names = append(names, name)
	}
	sort.Strings(names)

	ordered := make([]kv, 0, len(names))
	for _, n := range names {
		ordered = append(ordered, kv{Name: n, Pin: p.Tools[n]})
	}

	payload := struct {
		ServerName   string `json:"serverName"`
		BinaryPath   string `json:"binaryPath,omitempty"`
		BinarySHA256 string `json:"binarySha256,omitempty"`
		Tools        []kv   `json:"tools"`
	}{
		ServerName:   p.ServerName,
		BinaryPath:   p.BinaryPath,
		BinarySHA256: p.BinarySHA256,
		Tools:        ordered,
	}
	return json.Marshal(payload)
}

// CreateServerPin builds (and optionally signs) a pin manifest for a vetted server binary and tools.
func CreateServerPin(serverName, binaryPath string, tools []ToolDefinition, signer Signer) (*ServerPin, error) {
	pin := &ServerPin{
		ServerName: serverName,
		BinaryPath: binaryPath,
		Tools:      make(map[string]ToolPin, len(tools)),
	}

	if binaryPath != "" {
		h, err := HashFile(binaryPath)
		if err != nil {
			return nil, fmt.Errorf("failed to hash server binary %q: %w", binaryPath, err)
		}
		pin.BinarySHA256 = h
	}

	for _, tool := range tools {
		cb, err := tool.CanonicalBytes()
		if err != nil {
			return nil, err
		}
		tp := ToolPin{
			SHA256: HashBytes(cb),
		}
		if signer != nil {
			sig, err := signer.Sign(cb)
			if err != nil {
				return nil, fmt.Errorf("failed to sign tool %q: %w", tool.Name, err)
			}
			tp.Algorithm = signer.Algorithm()
			tp.Signature = sig
		}
		pin.Tools[tool.Name] = tp
	}

	if signer != nil {
		payload, err := pin.CanonicalPayload()
		if err != nil {
			return nil, err
		}
		sig, err := signer.Sign(payload)
		if err != nil {
			return nil, fmt.Errorf("failed to sign server manifest: %w", err)
		}
		pin.Algorithm = signer.Algorithm()
		pin.Signature = sig
	}

	return pin, nil
}

// PinValidator verifies server binaries and tool definitions against pinned manifests.
type PinValidator struct {
	verifiers *VerifierRegistry
}

func NewPinValidator(verifiers ...Verifier) *PinValidator {
	return &PinValidator{
		verifiers: NewVerifierRegistry(verifiers...),
	}
}

// VerifyBinary validates that the binary at path matches expectedSHA256.
func (v *PinValidator) VerifyBinary(path, expectedSHA256 string) error {
	if expectedSHA256 == "" {
		return ErrMissingPin
	}
	actual, err := HashFile(path)
	if err != nil {
		return fmt.Errorf("%w: unable to read binary %q: %v", ErrPinMismatch, path, err)
	}
	if !ConstantTimeHashEqual(actual, expectedSHA256) {
		return fmt.Errorf("%w: binary %q sha256 mismatch (got %s, pinned %s)", ErrPinMismatch, path, actual, expectedSHA256)
	}
	return nil
}

// VerifyManifestSignature verifies the outer signature on a ServerPin if present or required.
func (v *PinValidator) VerifyManifestSignature(pin *ServerPin, requireSignature bool) error {
	if pin == nil {
		return ErrMissingPin
	}
	if len(pin.Signature) == 0 {
		if requireSignature {
			return fmt.Errorf("%w: manifest signature required but missing", ErrSignatureInvalid)
		}
		return nil
	}
	payload, err := pin.CanonicalPayload()
	if err != nil {
		return err
	}
	return v.verifiers.Verify(pin.Algorithm, payload, pin.Signature)
}

// VerifyTools fails closed if any tool returned by tools/list is unpinned,
// silently added, or modified relative to the vetted ServerPin.
func (v *PinValidator) VerifyTools(tools []ToolDefinition, pin *ServerPin, requireSignature bool) error {
	if pin == nil {
		return ErrMissingPin
	}
	if err := v.VerifyManifestSignature(pin, requireSignature); err != nil {
		return err
	}

	for _, tool := range tools {
		tp, ok := pin.Tools[tool.Name]
		if !ok {
			return fmt.Errorf("%w: tool %q is not in pinned manifest", ErrUntrustedToolUpdate, tool.Name)
		}

		cb, err := tool.CanonicalBytes()
		if err != nil {
			return err
		}
		actualHash := HashBytes(cb)
		if !ConstantTimeHashEqual(actualHash, tp.SHA256) {
			return fmt.Errorf("%w: tool %q definition changed (got %s, pinned %s)", ErrPinMismatch, tool.Name, actualHash, tp.SHA256)
		}

		if len(tp.Signature) > 0 {
			if err := v.verifiers.Verify(tp.Algorithm, cb, tp.Signature); err != nil {
				return fmt.Errorf("tool %q signature invalid: %w", tool.Name, err)
			}
		} else if requireSignature {
			return fmt.Errorf("%w: tool %q missing required signature", ErrSignatureInvalid, tool.Name)
		}
	}

	return nil
}
