package remote

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/audit"
)

var (
	ErrInvalidJWT     = errors.New("mcp-shield: invalid JWT")
	ErrUnsupportedJWT = errors.New("mcp-shield: unsupported JWT signing algorithm")
	ErrKeyNotFound    = errors.New("mcp-shield: signing key (kid) not found in JWKS")
)

// OIDCConfig configures zero-dependency OIDC/JWT inbound verification.
type OIDCConfig struct {
	Issuer     string        // Required expected "iss" claim (e.g., https://accounts.google.com)
	Audience   string        // Required expected "aud" claim
	JWKSURL    string        // Optional explicit JWKS URL; if empty, fetched via OIDC discovery
	RoleClaim  string        // Claim name carrying roles/groups (default: "roles")
	CacheTTL   time.Duration // JWKS cache duration (default: 1h)
	ClockSkew  time.Duration // Allowed clock skew for exp/nbf (default: 30s)
	SSRF       SSRFPolicy    // SSRF policy for fetching discovery/JWKS endpoints
	HTTPClient *http.Client  // Optional override (e.g., for testing)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC (P-256)
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

// OIDCVerifier verifies RS256, ES256, and EdDSA JWTs against a cached JWKS.
type OIDCVerifier struct {
	cfg        OIDCConfig
	httpClient *http.Client

	mu          sync.RWMutex
	jwksURL     string
	keys        map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey | ed25519.PublicKey
	fetchedAt   time.Time
	lastRefresh time.Time
}

// NewOIDCVerifier validates cfg and returns an OIDCVerifier.
func NewOIDCVerifier(cfg OIDCConfig) (*OIDCVerifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, fmt.Errorf("mcp-shield: OIDC issuer is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, fmt.Errorf("mcp-shield: OIDC audience is required")
	}
	if cfg.RoleClaim == "" {
		cfg.RoleClaim = "roles"
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = time.Hour
	}
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 30 * time.Second
	}

	client := cfg.HTTPClient
	if client == nil {
		client = cfg.SSRF.NewSafeHTTPClient(15 * time.Second)
	}

	return &OIDCVerifier{
		cfg:        cfg,
		httpClient: client,
		jwksURL:    strings.TrimSpace(cfg.JWKSURL),
		keys:       make(map[string]any),
	}, nil
}

// Middleware authenticates incoming requests via Authorization: Bearer <jwt>,
// strips the Authorization header, and stores the verified Identity in ctx.
func (v *OIDCVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		prefix, token, ok := strings.Cut(authHdr, " ")
		if !ok || !strings.EqualFold(prefix, "Bearer") || strings.TrimSpace(token) == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-shield"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		id, err := v.VerifyToken(r.Context(), strings.TrimSpace(token))
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-shield", error="invalid_token"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Never forward the inbound OIDC JWT upstream.
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r.WithContext(audit.WithIdentity(r.Context(), id)))
	})
}

// VerifyToken validates a compact JWS JWT and extracts the caller Identity.
func (v *OIDCVerifier) VerifyToken(ctx context.Context, rawJWT string) (audit.Identity, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return audit.Identity{}, fmt.Errorf("%w: expected 3 segments", ErrInvalidJWT)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return audit.Identity{}, fmt.Errorf("%w: bad header encoding", ErrInvalidJWT)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return audit.Identity{}, fmt.Errorf("%w: bad payload encoding", ErrInvalidJWT)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return audit.Identity{}, fmt.Errorf("%w: bad signature encoding", ErrInvalidJWT)
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return audit.Identity{}, fmt.Errorf("%w: bad header JSON", ErrInvalidJWT)
	}

	switch header.Alg {
	case "RS256", "ES256", "EdDSA":
	default:
		return audit.Identity{}, fmt.Errorf("%w: %q", ErrUnsupportedJWT, header.Alg)
	}

	key, err := v.lookupKey(ctx, header.Kid)
	if err != nil {
		return audit.Identity{}, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifySignature(header.Alg, key, signingInput, sigBytes); err != nil {
		return audit.Identity{}, fmt.Errorf("%w: %v", ErrInvalidJWT, err)
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return audit.Identity{}, fmt.Errorf("%w: bad claims JSON", ErrInvalidJWT)
	}

	if err := v.validateClaims(claims); err != nil {
		return audit.Identity{}, err
	}

	id := audit.Identity{
		Subject: claimString(claims, "sub"),
		Email:   claimString(claims, "email"),
		Roles:   claimStrings(claims, v.cfg.RoleClaim),
	}
	if id.Subject == "" {
		return audit.Identity{}, fmt.Errorf("%w: missing sub claim", ErrInvalidJWT)
	}
	return id, nil
}

func (v *OIDCVerifier) validateClaims(claims map[string]any) error {
	iss := claimString(claims, "iss")
	if iss != v.cfg.Issuer {
		return fmt.Errorf("%w: issuer mismatch (got %q)", ErrInvalidJWT, iss)
	}

	auds := claimStrings(claims, "aud")
	audOK := false
	for _, a := range auds {
		if a == v.cfg.Audience {
			audOK = true
			break
		}
	}
	if !audOK {
		return fmt.Errorf("%w: audience mismatch", ErrInvalidJWT)
	}

	now := time.Now()
	expVal, hasExp := claimFloat(claims, "exp")
	if !hasExp || expVal <= 0 || expVal > 1e12 {
		return fmt.Errorf("%w: missing or out-of-range exp claim", ErrInvalidJWT)
	}
	exp := time.Unix(int64(expVal), 0)
	if now.After(exp.Add(v.cfg.ClockSkew)) {
		return fmt.Errorf("%w: token expired", ErrInvalidJWT)
	}

	if nbfVal, hasNbf := claimFloat(claims, "nbf"); hasNbf {
		if nbfVal < 0 || nbfVal > 1e12 {
			return fmt.Errorf("%w: out-of-range nbf claim", ErrInvalidJWT)
		}
		nbf := time.Unix(int64(nbfVal), 0)
		if now.Add(v.cfg.ClockSkew).Before(nbf) {
			return fmt.Errorf("%w: token not yet valid", ErrInvalidJWT)
		}
	}
	return nil
}

func (v *OIDCVerifier) lookupKey(ctx context.Context, kid string) (any, error) {
	v.mu.RLock()
	fresh := time.Since(v.fetchedAt) < v.cfg.CacheTTL && len(v.keys) > 0
	key, ok := v.keys[kid]
	canRefresh := time.Since(v.lastRefresh) > 30*time.Second
	v.mu.RUnlock()

	if fresh && ok {
		return key, nil
	}
	if fresh && !ok && !canRefresh {
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, kid)
	}

	if err := v.refreshJWKS(ctx); err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	key, ok = v.keys[kid]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, kid)
	}
	return key, nil
}

func (v *OIDCVerifier) refreshJWKS(ctx context.Context) error {
	v.mu.Lock()
	v.lastRefresh = time.Now()
	jwksURL := v.jwksURL
	v.mu.Unlock()

	if jwksURL == "" {
		discURL := strings.TrimRight(v.cfg.Issuer, "/") + "/.well-known/openid-configuration"
		if _, err := v.cfg.SSRF.ParseAndValidateURL(discURL); err != nil {
			return fmt.Errorf("OIDC discovery URL blocked: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
		if err != nil {
			return err
		}
		resp, err := v.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("OIDC discovery request failed: %w", err)
		}
		body, readErr := readBoundedBody(resp.Body, 128*1024)
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("OIDC discovery failed (HTTP %d)", resp.StatusCode)
		}
		var disc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(body, &disc); err != nil || disc.JWKSURI == "" {
			return fmt.Errorf("OIDC discovery missing jwks_uri")
		}
		jwksURL = disc.JWKSURI
	}

	if _, err := v.cfg.SSRF.ParseAndValidateURL(jwksURL); err != nil {
		return fmt.Errorf("JWKS URL blocked: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("JWKS fetch failed: %w", err)
	}
	body, readErr := readBoundedBody(resp.Body, 512*1024)
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS fetch failed (HTTP %d)", resp.StatusCode)
	}

	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("invalid JWKS JSON: %w", err)
	}

	parsed := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		pub, err := parseJWK(k)
		if err != nil || k.Kid == "" {
			continue
		}
		parsed[k.Kid] = pub
	}
	if len(parsed) == 0 {
		return fmt.Errorf("JWKS contained no usable keys")
	}

	v.mu.Lock()
	v.jwksURL = jwksURL
	v.keys = parsed
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func parseJWK(k jwk) (any, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eb {
			e = (e << 8) | int(b)
		}
		if e <= 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		n := new(big.Int).SetBytes(nb)
		if n.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key too weak (%d bits, minimum 2048)", n.BitLen())
		}
		return &rsa.PublicKey{
			N: n,
			E: e,
		}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key")
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

func verifySignature(alg string, key any, input, sig []byte) error {
	switch alg {
	case "RS256":
		rsaKey, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS256")
		}
		sum := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, sum[:], sig)
	case "ES256":
		ecKey, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ES256")
		}
		if len(sig) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256(input)
		if !ecdsa.Verify(ecKey, sum[:], r, s) {
			return errors.New("ECDSA signature invalid")
		}
		return nil
	case "EdDSA":
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch for EdDSA")
		}
		if !ed25519.Verify(edKey, input, sig) {
			return errors.New("EdDSA signature invalid")
		}
		return nil
	default:
		return ErrUnsupportedJWT
	}
}

func claimString(claims map[string]any, key string) string {
	s, _ := claims[key].(string)
	return s
}

func claimFloat(claims map[string]any, key string) (float64, bool) {
	v, ok := claims[key].(float64)
	return v, ok
}

func claimStrings(claims map[string]any, key string) []string {
	val, ok := claims[key]
	if !ok || val == nil {
		return nil
	}
	switch t := val.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
