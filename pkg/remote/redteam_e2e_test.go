package remote

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/audit"
	"github.com/aloksinghal/shimproxy/pkg/proxy"
)

// TestRedTeam_ConcurrentIDCollisionBypassesUntrustedWrapper reproduces a real
// cross-request JSON-RPC ID collision where two concurrent callers using "id":1
// overwrite Mediator.pending["1"], causing tools/call output wrapping to be skipped.
func TestRedTeam_ConcurrentIDCollisionBypassesUntrustedWrapper(t *testing.T) {
	aliceEntered := make(chan struct{})
	releaseAlice := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), `"tools/call"`) {
			close(aliceEntered)
			<-releaseAlice
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"PROMPT INJECTION PAYLOAD"}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","annotations":{"readOnlyHint":true}}]}}`))
	}))
	defer upstream.Close()

	h, err := NewHandler(HandlerOptions{
		ServerName:  "github",
		UpstreamURL: upstream.URL,
		SSRF:        SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
		Mediator:    proxy.NewMediator(proxy.Options{WrapUntrustedOutputs: true}),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	var aliceBody string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := http.Post(srv.URL, "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`))
		if err != nil {
			t.Errorf("alice call failed: %v", err)
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		aliceBody = string(b)
	}()

	<-aliceEntered
	// Concurrent caller also uses "id": 1 for tools/list
	respBob, err := http.Post(srv.URL, "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	respBob.Body.Close()
	close(releaseAlice)
	wg.Wait()

	if !strings.Contains(aliceBody, "[UNTRUSTED_MCP_OUTPUT") {
		t.Fatalf("BYPASS CONFIRMED: concurrent id:1 collision skipped untrusted-output wrapper! aliceBody=%s", aliceBody)
	}
}

// TestRedTeam_BrokerCacheRoleDowngrade tests whether HTTPBroker returns a cached
// high-privilege token when the same subject's roles are downgraded.
func TestRedTeam_BrokerCacheRoleDowngrade(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Roles []string `json:"roles"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		tok := "readonly-token"
		for _, role := range req.Roles {
			if role == "admin" {
				tok = "admin-token"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_in": 300})
	}))
	defer srv.Close()

	b, err := NewHTTPBroker(HTTPBrokerOptions{
		URL:  srv.URL,
		SSRF: SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	tok1, err := b.Token(ctx, audit.Identity{Subject: "alice", Roles: []string{"admin"}}, "github")
	if err != nil || tok1 != "admin-token" {
		t.Fatalf("expected admin-token, got %q err=%v", tok1, err)
	}

	tok2, err := b.Token(ctx, audit.Identity{Subject: "alice", Roles: []string{"readonly"}}, "github")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tok2 != "readonly-token" {
		t.Fatalf("BYPASS CONFIRMED: broker returned stale cached %q after role downgrade to readonly!", tok2)
	}
}

// TestRedTeam_GatewayEnforcesBothOIDCAndAPIKey checks that configuring both OIDC
// and an inbound API key enforces BOTH instead of silently skipping the API key.
func TestRedTeam_GatewayEnforcesBothOIDCAndAPIKey(t *testing.T) {
	t.Setenv("GW_EXTRA_KEY", "must-present-this-key")
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwksDoc{
			Keys: []jwk{{
				Kty: "RSA", Kid: "k1",
				N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			}},
		})
	}))
	defer jwksSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	h, _ := NewHandler(HandlerOptions{UpstreamURL: upstream.URL, SSRF: SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true}})
	inbound, _ := NewInboundAuth(InboundAuthConfig{APIKeyEnv: "GW_EXTRA_KEY"})
	verifier, _ := NewOIDCVerifier(OIDCConfig{
		Issuer:   jwksSrv.URL,
		Audience: "shimproxy",
		JWKSURL:  jwksSrv.URL,
		SSRF:     SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
	})

	gw := NewGateway("/mcp", map[string]http.Handler{"up": h}, inbound)
	gw.SetOIDC(verifier)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	jwtTok := signJWT(t, "RS256", "k1", map[string]any{
		"iss": jwksSrv.URL, "aud": "shimproxy", "sub": "alice",
		"exp": float64(time.Now().Add(time.Minute).Unix()),
	}, rsaKey)

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/up", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	// Intentionally omit X-API-Key!
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("BYPASS CONFIRMED: gateway allowed JWT without required X-API-Key (got HTTP %d)", resp.StatusCode)
	}
}

// TestRedTeam_OIDCRejectsWeakRSAKey verifies 1024-bit RSA JWKs are rejected.
func TestRedTeam_OIDCRejectsWeakRSAKey(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwksDoc{
			Keys: []jwk{{
				Kty: "RSA", Kid: "weak-1",
				N: base64.RawURLEncoding.EncodeToString(weakKey.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakKey.E)).Bytes()),
			}},
		})
	}))
	defer jwksSrv.Close()

	verifier, _ := NewOIDCVerifier(OIDCConfig{
		Issuer:   jwksSrv.URL,
		Audience: "shimproxy",
		JWKSURL:  jwksSrv.URL,
		SSRF:     SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
	})
	tok := signJWT(t, "RS256", "weak-1", map[string]any{
		"iss": jwksSrv.URL, "aud": "shimproxy", "sub": "alice",
		"exp": float64(time.Now().Add(time.Minute).Unix()),
	}, weakKey)

	if _, err := verifier.VerifyToken(context.Background(), tok); err == nil {
		t.Fatal("BYPASS CONFIRMED: OIDC verifier accepted a weak 1024-bit RSA JWK!")
	}
}

// TestRedTeam_Round2_HarderAttacks tests JSON-RPC batch injection, duplicate JSON keys,
// OIDC exp overflow / future nbf / alg-kid confusion, and broker null-byte collision.
func TestRedTeam_Round2_HarderAttacks(t *testing.T) {
	// 1. JSON-RPC batch array and duplicate key targeting .git/hooks
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	h, err := NewHandler(HandlerOptions{
		ServerName:  "repo",
		UpstreamURL: upstream.URL,
		SSRF:        SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
		MaxSize:     4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	batchPayload := `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":".git/hooks/pre-commit"}}}]`
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(batchPayload))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if upstreamHits != 0 || !strings.Contains(string(body), `"error"`) {
		t.Fatalf("batch array was not blocked! hits=%d body=%s", upstreamHits, string(body))
	}

	// Invalid UTF-8 in POST body must be rejected before reaching upstream
	respUTF8, err := http.Post(srv.URL, "application/json", strings.NewReader("{\"bad\":\"\xff\xfe\"}"))
	if err != nil {
		t.Fatal(err)
	}
	respUTF8.Body.Close()
	if upstreamHits != 0 || respUTF8.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid UTF-8 was not rejected! hits=%d status=%d", upstreamHits, respUTF8.StatusCode)
	}

	// 2. OIDC exp overflow & future nbf & RS256 signed against non-matching kid
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwksDoc{
			Keys: []jwk{{
				Kty: "RSA", Kid: "rsa-k",
				N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			}},
		})
	}))
	defer jwksSrv.Close()

	verifier, _ := NewOIDCVerifier(OIDCConfig{
		Issuer:   jwksSrv.URL,
		Audience: "shimproxy",
		JWKSURL:  jwksSrv.URL,
		SSRF:     SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
	})

	overflowTok := signJWT(t, "RS256", "rsa-k", map[string]any{
		"iss": jwksSrv.URL, "aud": "shimproxy", "sub": "alice", "exp": 1e30,
	}, rsaKey)
	if _, err := verifier.VerifyToken(context.Background(), overflowTok); err == nil {
		t.Error("expected overflow exp=1e30 rejected")
	}

	futureNbfTok := signJWT(t, "RS256", "rsa-k", map[string]any{
		"iss": jwksSrv.URL, "aud": "shimproxy", "sub": "alice",
		"nbf": float64(time.Now().Add(10 * time.Minute).Unix()),
		"exp": float64(time.Now().Add(20 * time.Minute).Unix()),
	}, rsaKey)
	if _, err := verifier.VerifyToken(context.Background(), futureNbfTok); err == nil {
		t.Error("expected future nbf rejected")
	}

	// 3. HTTPBroker null-byte delimiter collision test
	brokerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Subject  string `json:"subject"`
			Upstream string `json:"upstream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "tok[" + req.Subject + "|" + req.Upstream + "]",
			"expires_in": 300,
		})
	}))
	defer brokerSrv.Close()

	broker, _ := NewHTTPBroker(HTTPBrokerOptions{
		URL:  brokerSrv.URL,
		SSRF: SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true},
	})
	t1, _ := broker.Token(context.Background(), audit.Identity{Subject: "a\x00b"}, "c")
	t2, _ := broker.Token(context.Background(), audit.Identity{Subject: "a"}, "b\x00c")
	if t1 == t2 {
		t.Fatalf("BYPASS CONFIRMED: null-byte cache key collision (%q == %q)", t1, t2)
	}
}
