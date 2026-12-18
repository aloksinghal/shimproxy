package integrity

import (
	"errors"
	"fmt"
	"sort"
	"sync"
)

var (
	ErrRegistryImmutable = errors.New("mcp-shield: vetted tool registry is sealed and immutable at runtime")
)

// ImmutableToolRegistry holds vetted tool definitions in an unexported, deep-copied
// store. Once sealed, definitions cannot be added, modified, or overwritten at runtime,
// and all reads return defensive clones.
type ImmutableToolRegistry struct {
	mu     sync.RWMutex
	sealed bool
	tools  map[string]ToolDefinition
	hashes map[string]string
}

func NewImmutableToolRegistry() *ImmutableToolRegistry {
	return &ImmutableToolRegistry{
		tools:  make(map[string]ToolDefinition),
		hashes: make(map[string]string),
	}
}

// RegisterAll registers and deep-clones vetted tool definitions before sealing.
func (r *ImmutableToolRegistry) RegisterAll(defs []ToolDefinition) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.sealed {
		return ErrRegistryImmutable
	}

	for _, def := range defs {
		if def.Name == "" {
			return errors.New("mcp-shield: tool name cannot be empty")
		}
		h, err := def.CanonicalHash()
		if err != nil {
			return fmt.Errorf("failed to hash tool %q: %w", def.Name, err)
		}
		r.tools[def.Name] = def.Clone()
		r.hashes[def.Name] = h
	}
	return nil
}

// Seal freezes the registry so all subsequent modifications fail closed.
func (r *ImmutableToolRegistry) Seal() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sealed = true
}

// IsSealed reports whether the registry is locked read-only.
func (r *ImmutableToolRegistry) IsSealed() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sealed
}

// Get returns a defensive deep clone of a vetted tool definition.
func (r *ImmutableToolRegistry) Get(name string) (ToolDefinition, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	def, ok := r.tools[name]
	if !ok {
		return ToolDefinition{}, false
	}
	return def.Clone(), true
}

// Hash returns the canonical SHA-256 hash recorded when the tool was vetted.
func (r *ImmutableToolRegistry) Hash(name string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.hashes[name]
	return h, ok
}

// List returns defensive deep clones of all vetted tools in deterministic order.
func (r *ImmutableToolRegistry) List() []ToolDefinition {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make([]string, 0, len(r.tools))
	for name := range r.tools {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]ToolDefinition, 0, len(names))
	for _, name := range names {
		out = append(out, r.tools[name].Clone())
	}
	return out
}
