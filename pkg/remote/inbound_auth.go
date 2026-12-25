package remote

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// InboundAuthConfig specifies credentials required from callers connecting to
// the mcp-shield HTTP gateway.
type InboundAuthConfig struct {
	BearerTokenEnv  string
	BearerTokenFile string
	APIKeyHeader    string // Defaults to "X-API-Key" when APIKeyEnv is set
	APIKeyEnv       string
}

// InboundAuth validates incoming client credentials in constant time and strips
// inbound auth headers before handing requests to the upstream proxy.
type InboundAuth struct {
	bearerToken  string
	apiKeyHeader string
	apiKeyValue  string
}

// NewInboundAuth loads inbound authentication secrets and fails closed if any
// configured env var or token file is missing or empty.
func NewInboundAuth(cfg InboundAuthConfig) (*InboundAuth, error) {
	if cfg.BearerTokenEnv != "" && cfg.BearerTokenFile != "" {
		return nil, fmt.Errorf("mcp-shield: specify only one of inbound BearerTokenEnv or BearerTokenFile")
	}
	ia := &InboundAuth{}

	if cfg.BearerTokenEnv != "" {
		val, ok := os.LookupEnv(cfg.BearerTokenEnv)
		val = strings.TrimSpace(val)
		if !ok || val == "" {
			return nil, fmt.Errorf("mcp-shield: inbound auth env var %q is unset or empty", cfg.BearerTokenEnv)
		}
		ia.bearerToken = val
	}
	if cfg.BearerTokenFile != "" {
		raw, err := os.ReadFile(cfg.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("mcp-shield: failed to read inbound auth token file %q: %w", cfg.BearerTokenFile, err)
		}
		val := strings.TrimSpace(string(raw))
		if val == "" {
			return nil, fmt.Errorf("mcp-shield: inbound auth token file %q is empty", cfg.BearerTokenFile)
		}
		ia.bearerToken = val
	}

	if cfg.APIKeyEnv != "" {
		val, ok := os.LookupEnv(cfg.APIKeyEnv)
		val = strings.TrimSpace(val)
		if !ok || val == "" {
			return nil, fmt.Errorf("mcp-shield: inbound API key env var %q is unset or empty", cfg.APIKeyEnv)
		}
		hdr := strings.TrimSpace(cfg.APIKeyHeader)
		if hdr == "" {
			hdr = "X-API-Key"
		}
		ia.apiKeyHeader = http.CanonicalHeaderKey(hdr)
		ia.apiKeyValue = val
	}

	return ia, nil
}

// Enabled reports whether inbound authentication is configured.
func (ia *InboundAuth) Enabled() bool {
	return ia != nil && (ia.bearerToken != "" || ia.apiKeyValue != "")
}

// Middleware wraps next with constant-time inbound auth validation.
// When neither bearer token nor API key is configured, it passes through.
func (ia *InboundAuth) Middleware(next http.Handler) http.Handler {
	if !ia.Enabled() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ia.authorized(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-shield"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Strip inbound gateway credentials so they are never forwarded upstream.
		r.Header.Del("Authorization")
		if ia.apiKeyHeader != "" {
			r.Header.Del(ia.apiKeyHeader)
		}
		next.ServeHTTP(w, r)
	})
}

// APIKeyMiddleware enforces only the configured API key header (so it can be
// composed cleanly alongside OIDCVerifier without colliding on Authorization).
func (ia *InboundAuth) APIKeyMiddleware(next http.Handler) http.Handler {
	if ia == nil || ia.apiKeyValue == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(ia.apiKeyHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(ia.apiKeyValue)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Header.Del(ia.apiKeyHeader)
		next.ServeHTTP(w, r)
	})
}

func (ia *InboundAuth) authorized(r *http.Request) bool {
	if ia.bearerToken != "" {
		authHdr := r.Header.Get("Authorization")
		prefix, token, ok := strings.Cut(authHdr, " ")
		if !ok || !strings.EqualFold(prefix, "Bearer") {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(ia.bearerToken)) != 1 {
			return false
		}
	}
	if ia.apiKeyValue != "" {
		got := r.Header.Get(ia.apiKeyHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(ia.apiKeyValue)) != 1 {
			return false
		}
	}
	return true
}
