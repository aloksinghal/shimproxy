package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/audit"
)

var (
	ErrBrokerDenied = errors.New("mcp-shield: token broker denied upstream credential")
)

// TokenBroker resolves short-lived, least-privilege upstream credentials for an
// authenticated caller identity and target MCP upstream. Implementations can wrap
// HashiCorp Vault, AWS Secrets Manager, or GitHub App installation token minters.
type TokenBroker interface {
	Token(ctx context.Context, id audit.Identity, upstream string) (string, error)
}

// TokenBrokerFunc adapts a function to TokenBroker.
type TokenBrokerFunc func(ctx context.Context, id audit.Identity, upstream string) (string, error)

func (f TokenBrokerFunc) Token(ctx context.Context, id audit.Identity, upstream string) (string, error) {
	return f(ctx, id, upstream)
}

// HTTPBrokerOptions configures HTTPBroker for external secret/token exchange services.
type HTTPBrokerOptions struct {
	URL         string
	BearerToken string        // Optional auth token for calling the broker itself
	SSRF        SSRFPolicy    // SSRF policy guarding calls to the broker URL
	Timeout     time.Duration // HTTP timeout (default 10s)
	HTTPClient  *http.Client
}

type cachedToken struct {
	token     string
	expiresAt time.Time
}

// HTTPBroker requests scoped upstream tokens over HTTP POST {subject, email, roles, upstream}
// and caches them in memory per (subject, upstream) until shortly before expiry.
type HTTPBroker struct {
	url    string
	token  string
	client *http.Client

	mu    sync.Mutex
	cache map[string]cachedToken
}

// NewHTTPBroker validates opts and returns an HTTPBroker.
func NewHTTPBroker(opts HTTPBrokerOptions) (*HTTPBroker, error) {
	if _, err := opts.SSRF.ParseAndValidateURL(opts.URL); err != nil {
		return nil, fmt.Errorf("invalid token broker URL: %w", err)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := opts.HTTPClient
	if client == nil {
		client = opts.SSRF.NewSafeHTTPClient(timeout)
	}
	return &HTTPBroker{
		url:    opts.URL,
		token:  opts.BearerToken,
		client: client,
		cache:  make(map[string]cachedToken),
	}, nil
}

// Token returns a cached token for (id.Subject, upstream) or fetches a fresh one.
func (b *HTTPBroker) Token(ctx context.Context, id audit.Identity, upstream string) (string, error) {
	if id.Subject == "" {
		return "", fmt.Errorf("%w: missing caller subject", ErrBrokerDenied)
	}
	cacheKey := brokerCacheKey(id, upstream)

	b.mu.Lock()
	if entry, ok := b.cache[cacheKey]; ok && time.Now().Before(entry.expiresAt) {
		b.mu.Unlock()
		return entry.token, nil
	}
	b.mu.Unlock()

	reqBody, err := json.Marshal(map[string]any{
		"subject":  id.Subject,
		"email":    id.Email,
		"roles":    id.Roles,
		"upstream": upstream,
	})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}

	resp, err := b.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("token broker request failed: %w", err)
	}
	defer resp.Body.Close()

	body, readErr := readBoundedBody(resp.Body, 32*1024)
	if readErr != nil {
		return "", fmt.Errorf("token broker response read failed: %w", readErr)
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return "", fmt.Errorf("%w: HTTP %d", ErrBrokerDenied, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("token broker returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Token     string `json:"token"`
		ExpiresIn int64  `json:"expires_in"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("invalid token broker JSON: %w", err)
	}
	tok := strings.TrimSpace(parsed.Token)
	if tok == "" {
		return "", fmt.Errorf("%w: empty token returned", ErrBrokerDenied)
	}

	// Cache only when expiry metadata is provided, with a 30s safety margin.
	var expiresAt time.Time
	if parsed.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, parsed.ExpiresAt); err == nil {
			expiresAt = t.Add(-30 * time.Second)
		}
	} else if parsed.ExpiresIn > 30 {
		expiresAt = time.Now().Add(time.Duration(parsed.ExpiresIn-30) * time.Second)
	}
	if !expiresAt.IsZero() && time.Now().Before(expiresAt) {
		b.mu.Lock()
		b.cache[cacheKey] = cachedToken{token: tok, expiresAt: expiresAt}
		b.mu.Unlock()
	}

	return tok, nil
}

func brokerCacheKey(id audit.Identity, upstream string) string {
	roles := make([]string, len(id.Roles))
	copy(roles, id.Roles)
	sort.Strings(roles)
	canonical, _ := json.Marshal(struct {
		Subject  string   `json:"subject"`
		Email    string   `json:"email"`
		Roles    []string `json:"roles"`
		Upstream string   `json:"upstream"`
	}{
		Subject:  id.Subject,
		Email:    id.Email,
		Roles:    roles,
		Upstream: upstream,
	})
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}
