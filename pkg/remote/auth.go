package remote

import (
	"fmt"
	"net/http"
	"os"
	"strings"
)

// AuthConfig configures outbound credential injection for remote MCP servers.
// Secrets are loaded strictly from environment variables or files and are never
// returned to MCP clients or written to audit logs.
type AuthConfig struct {
	// BearerTokenEnv is the name of an environment variable containing the Bearer token.
	BearerTokenEnv string
	// BearerTokenFile is a path to a file containing the Bearer token (trimmed).
	BearerTokenFile string
	// HeaderEnvSpecs maps outbound header names to environment variable names ("Header-Name=ENV_VAR").
	HeaderEnvSpecs []string
}

// AuthInjector applies pre-loaded outbound authentication headers to upstream requests.
type AuthInjector struct {
	bearerToken string
	headers     map[string]string
}

// NewAuthInjector loads credentials from cfg and fails closed if any referenced
// env var or token file is missing or empty.
func NewAuthInjector(cfg AuthConfig) (*AuthInjector, error) {
	inj := &AuthInjector{
		headers: make(map[string]string),
	}

	if cfg.BearerTokenEnv != "" && cfg.BearerTokenFile != "" {
		return nil, fmt.Errorf("mcp-shield: specify only one of BearerTokenEnv or BearerTokenFile")
	}

	if cfg.BearerTokenEnv != "" {
		val, ok := os.LookupEnv(cfg.BearerTokenEnv)
		val = strings.TrimSpace(val)
		if !ok || val == "" {
			return nil, fmt.Errorf("mcp-shield: auth token env var %q is unset or empty", cfg.BearerTokenEnv)
		}
		inj.bearerToken = val
	}

	if cfg.BearerTokenFile != "" {
		raw, err := os.ReadFile(cfg.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("mcp-shield: failed to read auth token file %q: %w", cfg.BearerTokenFile, err)
		}
		val := strings.TrimSpace(string(raw))
		if val == "" {
			return nil, fmt.Errorf("mcp-shield: auth token file %q is empty", cfg.BearerTokenFile)
		}
		inj.bearerToken = val
	}

	for _, spec := range cfg.HeaderEnvSpecs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		hdr, envName, ok := strings.Cut(spec, "=")
		hdr = strings.TrimSpace(hdr)
		envName = strings.TrimSpace(envName)
		if !ok || hdr == "" || envName == "" {
			return nil, fmt.Errorf("mcp-shield: invalid header-env spec %q (expected Header=ENV_VAR)", spec)
		}
		val, exists := os.LookupEnv(envName)
		val = strings.TrimSpace(val)
		if !exists || val == "" {
			return nil, fmt.Errorf("mcp-shield: header env var %q for header %q is unset or empty", envName, hdr)
		}
		inj.headers[http.CanonicalHeaderKey(hdr)] = val
	}

	return inj, nil
}

// Apply injects outbound credentials onto req.Header, replacing any client-supplied
// values for Authorization or configured header names.
func (a *AuthInjector) Apply(req *http.Request) {
	if a == nil || req == nil {
		return
	}
	if a.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.bearerToken)
	}
	for k, v := range a.headers {
		req.Header.Set(k, v)
	}
}

// HeaderNames returns the canonical names of injected headers (never their values)
// for safe diagnostic logging.
func (a *AuthInjector) HeaderNames() []string {
	if a == nil {
		return nil
	}
	var names []string
	if a.bearerToken != "" {
		names = append(names, "Authorization")
	}
	for k := range a.headers {
		names = append(names, k)
	}
	return names
}

// StripClientAuth removes client-supplied auth headers when the proxy injects
// its own credentials or forwards requests to a remote upstream.
func StripClientAuth(h http.Header) {
	h.Del("Authorization")
	h.Del("Proxy-Authorization")
	h.Del("Cookie")
}
