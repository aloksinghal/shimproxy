package remote

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGateway_MultiUpstreamAndInboundAuth(t *testing.T) {
	t.Setenv("GW_CLIENT_TOKEN", "client-gw-token")
	t.Setenv("UP_A_TOKEN", "upstream-a-secret")
	t.Setenv("UP_B_TOKEN", "upstream-b-secret")

	upA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer upstream-a-secret" {
			t.Errorf("upstream A got wrong auth: %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"server":"alpha"}}`))
	}))
	defer upA.Close()

	upB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer upstream-b-secret" {
			t.Errorf("upstream B got wrong auth: %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"server":"beta"}}`))
	}))
	defer upB.Close()

	injA, _ := NewAuthInjector(AuthConfig{BearerTokenEnv: "UP_A_TOKEN"})
	injB, _ := NewAuthInjector(AuthConfig{BearerTokenEnv: "UP_B_TOKEN"})
	hA, _ := NewHandler(HandlerOptions{UpstreamURL: upA.URL, SSRF: SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true}, Auth: injA})
	hB, _ := NewHandler(HandlerOptions{UpstreamURL: upB.URL, SSRF: SSRFPolicy{AllowInsecureHTTP: true, AllowPrivateIPs: true}, Auth: injB})

	inbound, err := NewInboundAuth(InboundAuthConfig{BearerTokenEnv: "GW_CLIENT_TOKEN"})
	if err != nil {
		t.Fatalf("NewInboundAuth: %v", err)
	}

	gw := NewGateway("/mcp", map[string]http.Handler{"alpha": hA, "beta": hB}, inbound)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// 1. /healthz works without auth
	healthResp, err := http.Get(srv.URL + "/healthz")
	if err != nil || healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got err=%v", err)
	}
	healthResp.Body.Close()

	// 2. Unauthenticated /mcp/alpha -> 401
	unauthResp, err := http.Post(srv.URL+"/mcp/alpha", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 for unauthenticated caller, got %d", unauthResp.StatusCode)
	}

	// 3. Authenticated /mcp/alpha & /mcp/beta route independently
	for _, name := range []string{"alpha", "beta"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/"+name, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer client-gw-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), name) {
			t.Errorf("expected %s response, got %d: %s", name, resp.StatusCode, string(body))
		}
	}

	// 4. Unknown upstream -> 404
	req404, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/unknown", strings.NewReader(`{}`))
	req404.Header.Set("Authorization", "Bearer client-gw-token")
	resp404, err := http.DefaultClient.Do(req404)
	if err != nil {
		t.Fatal(err)
	}
	resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 for unknown upstream, got %d", resp404.StatusCode)
	}
}
