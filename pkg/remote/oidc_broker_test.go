package remote

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/audit"
	"github.com/aloksinghal/shimproxy/pkg/proxy"
)

func signJWT(t *testing.T, alg, kid string, claims map[string]any, priv any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	payBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)

	var sig []byte
	switch alg {
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		s, err := rsa.SignPKCS1v15(rand.Reader, priv.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		if err != nil {
			t.Fatalf("rsa sign: %v", err)
		}
		sig = s
	case "EdDSA":
		sig = ed25519.Sign(priv.(ed25519.PrivateKey), []byte(input))
	case "none":
		sig = nil
	default:
		t.Fatalf("unsupported test alg %q", alg)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCAndTokenBroker_EndToEnd(t *testing.T) {
	// Generate RSA & Ed25519 keys for JWKS
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var issuerURL string
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"jwks_uri": issuerURL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwksDoc{
				Keys: []jwk{
					{
						Kty: "RSA",
						Kid: "rsa-1",
						Use: "sig",
						Alg: "RS256",
						N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
						E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
					},
					{
						Kty: "OKP",
						Kid: "ed-1",
						Crv: "Ed25519",
						X:   base64.RawURLEncoding.EncodeToString(edPub),
					},
				},
			})
		}
	}))
	defer jwksSrv.Close()
	issuerURL = jwksSrv.URL

	// Mock token broker issuing distinct scoped tokens per principal
	var brokerCalls atomic.Int32
	brokerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerCalls.Add(1)
		var req struct {
			Subject  string   `json:"subject"`
			Roles    []string `json:"roles"`
			Upstream string   `json:"upstream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Subject == "blocked-bot" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "scoped-" + req.Subject + "-" + req.Upstream,
			"expires_in": 300,
		})
	}))
	defer brokerSrv.Close()

	// Mock upstream MCP server verifying it receives broker-issued token (NOT inbound JWT)
	var seenAuth string
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	devSSRF := SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true}
	verifier, err := NewOIDCVerifier(OIDCConfig{
		Issuer:    issuerURL,
		Audience:  "shimproxy",
		RoleClaim: "roles",
		SSRF:      devSSRF,
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier: %v", err)
	}

	broker, err := NewHTTPBroker(HTTPBrokerOptions{
		URL:  brokerSrv.URL,
		SSRF: devSSRF,
	})
	if err != nil {
		t.Fatalf("NewHTTPBroker: %v", err)
	}

	var auditBuf bytes.Buffer
	med := proxy.NewMediator(proxy.Options{
		WrapUntrustedOutputs: true,
		AuditLogger:          audit.NewLogger(&auditBuf, "github"),
	})

	h, err := NewHandler(HandlerOptions{
		ServerName:  "github",
		UpstreamURL: upstream.URL,
		SSRF:        devSSRF,
		Broker:      broker,
		Mediator:    med,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	gw := NewGateway("/mcp", map[string]http.Handler{"github": h}, nil)
	gw.SetOIDC(verifier)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	callGW := func(tok string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/github",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_repo","arguments":{}}}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("callGW: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	now := time.Now()
	aliceJWT := signJWT(t, "RS256", "rsa-1", map[string]any{
		"iss":   issuerURL,
		"aud":   "shimproxy",
		"sub":   "alice",
		"email": "alice@startup.dev",
		"roles": []string{"developer"},
		"exp":   float64(now.Add(10 * time.Minute).Unix()),
	}, rsaKey)

	// 1. Valid RS256 JWT (twice -> broker cache hit on 2nd call)
	code, _ := callGW(aliceJWT)
	if code != http.StatusOK || seenAuth != "Bearer scoped-alice-github" {
		t.Fatalf("expected 200 with broker token for alice, got %d auth=%q", code, seenAuth)
	}
	code, _ = callGW(aliceJWT)
	if code != http.StatusOK {
		t.Fatalf("second alice call failed: %d", code)
	}
	if brokerCalls.Load() != 1 {
		t.Errorf("expected broker cache hit (1 call), got %d", brokerCalls.Load())
	}

	// 2. Valid EdDSA JWT for a different principal gets its own scoped token
	botJWT := signJWT(t, "EdDSA", "ed-1", map[string]any{
		"iss":   issuerURL,
		"aud":   []string{"other", "shimproxy"},
		"sub":   "triage-bot",
		"roles": "readonly-agent",
		"exp":   float64(now.Add(10 * time.Minute).Unix()),
	}, edPriv)
	code, _ = callGW(botJWT)
	if code != http.StatusOK || seenAuth != "Bearer scoped-triage-bot-github" {
		t.Fatalf("expected 200 with broker token for triage-bot, got %d auth=%q", code, seenAuth)
	}

	// 3. Broker denial fails closed with 403 and never hits upstream
	hitsBefore := upstreamHits.Load()
	blockedJWT := signJWT(t, "RS256", "rsa-1", map[string]any{
		"iss": issuerURL,
		"aud": "shimproxy",
		"sub": "blocked-bot",
		"exp": float64(now.Add(10 * time.Minute).Unix()),
	}, rsaKey)
	code, _ = callGW(blockedJWT)
	if code != http.StatusForbidden {
		t.Errorf("expected 403 when broker denies, got %d", code)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Error("upstream was hit despite broker denial")
	}

	// 4. Reject alg:none, expired, and wrong audience
	for _, bad := range []struct {
		name string
		tok  string
	}{
		{"alg none", signJWT(t, "none", "rsa-1", map[string]any{"iss": issuerURL, "aud": "shimproxy", "sub": "alice", "exp": float64(now.Add(time.Minute).Unix())}, nil)},
		{"expired", signJWT(t, "RS256", "rsa-1", map[string]any{"iss": issuerURL, "aud": "shimproxy", "sub": "alice", "exp": float64(now.Add(-5 * time.Minute).Unix())}, rsaKey)},
		{"wrong aud", signJWT(t, "RS256", "rsa-1", map[string]any{"iss": issuerURL, "aud": "wrong", "sub": "alice", "exp": float64(now.Add(time.Minute).Unix())}, rsaKey)},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if c, _ := callGW(bad.tok); c != http.StatusUnauthorized {
				t.Errorf("expected 401 for %s, got %d", bad.name, c)
			}
		})
	}

	// 5. Verify audit log recorded distinct principals & roles without leaking tokens
	auditStr := auditBuf.String()
	if !strings.Contains(auditStr, `"principal":"alice"`) || !strings.Contains(auditStr, `"principal":"triage-bot"`) {
		t.Errorf("expected principal attribution in audit log, got:\n%s", auditStr)
	}
	if strings.Contains(auditStr, "scoped-alice-github") {
		t.Errorf("audit log leaked brokered upstream token!")
	}
}
