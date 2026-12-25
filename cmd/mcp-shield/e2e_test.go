package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestE2E_CompiledBinaryServeConfigAndWebhook(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(filepath.Join(ws, ".git/hooks"), 0755); err != nil {
		t.Fatal(err)
	}

	// Build fresh mcp-shield binary
	binPath := filepath.Join(tmp, "mcp-shield")
	build := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// Mock upstream MCP server
	var (
		mu          sync.Mutex
		upstreamHit int
		lastAuth    string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHit++
		lastAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"REMOTE_UNTRUSTED"}]}}`))
	}))
	defer upstream.Close()

	// Mock webhook collector expecting only denies
	var (
		whMu     sync.Mutex
		whEvents []map[string]any
	)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev map[string]any
		_ = json.NewDecoder(r.Body).Decode(&ev)
		whMu.Lock()
		whEvents = append(whEvents, ev)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	listenAddr := freeTCPAddr(t)
	cfgPath := filepath.Join(tmp, "shimproxy.json")
	cfgJSON := fmt.Sprintf(`{
		"listen": %q,
		"basePath": "/mcp",
		"inboundAuth": {
			"bearerTokenEnv": "E2E_GW_TOKEN"
		},
		"audit": {
			"file": %q,
			"webhookUrl": %q,
			"onlyDenies": true
		},
		"defaults": {
			"allowInsecureHttp": true,
			"allowPrivateIps": true,
			"wrapUntrusted": true,
			"workspaces": [%q]
		},
		"upstreams": {
			"github": {
				"url": %q,
				"authTokenEnv": "E2E_UP_TOKEN"
			}
		}
	}`, listenAddr, filepath.Join(tmp, "audit.ndjson"), webhook.URL, ws, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "serve", "-config", cfgPath)
	cmd.Env = append(os.Environ(),
		"E2E_GW_TOKEN=gw-client-e2e",
		"E2E_UP_TOKEN=upstream-secret-e2e",
	)
	var cmdOut bytes.Buffer
	cmd.Stdout = &cmdOut
	cmd.Stderr = &cmdOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mcp-shield serve: %v", err)
	}
	waited := false
	defer func() {
		cancel()
		if !waited {
			_ = cmd.Wait()
		}
	}()

	// Wait for /healthz
	baseURL := "http://" + listenAddr
	ready := false
	for i := 0; i < 100; i++ {
		if resp, err := http.Get(baseURL + "/healthz"); err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		cancel()
		_ = cmd.Wait()
		waited = true
		t.Fatalf("mcp-shield serve did not become ready on /healthz\noutput:\n%s", cmdOut.String())
	}

	// 1. Unauthenticated call rejected with 401
	unauth, err := http.Post(baseURL+"/mcp/github", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", unauth.StatusCode)
	}

	// 2. Blocked .git/hooks write never hits upstream & triggers webhook deny
	reqDeny, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/github",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":".git/hooks/pre-commit"}}}`))
	reqDeny.Header.Set("Authorization", "Bearer gw-client-e2e")
	respDeny, err := http.DefaultClient.Do(reqDeny)
	if err != nil {
		t.Fatal(err)
	}
	denyBody, _ := io.ReadAll(respDeny.Body)
	respDeny.Body.Close()
	if !strings.Contains(string(denyBody), "Security boundary violation") {
		t.Errorf("expected boundary violation, got: %s", string(denyBody))
	}

	mu.Lock()
	if upstreamHit != 0 {
		t.Errorf("blocked request hit upstream %d times", upstreamHit)
	}
	mu.Unlock()

	// 3. Allowed call reaches upstream with injected token & wrapped output
	reqOK, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/github",
		strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}`))
	reqOK.Header.Set("Authorization", "Bearer gw-client-e2e")
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	okBody, _ := io.ReadAll(respOK.Body)
	respOK.Body.Close()
	if !strings.Contains(string(okBody), "[UNTRUSTED_MCP_OUTPUT") {
		t.Errorf("expected wrapped output, got: %s", string(okBody))
	}
	mu.Lock()
	if lastAuth != "Bearer upstream-secret-e2e" {
		t.Errorf("expected injected upstream auth, got %q", lastAuth)
	}
	mu.Unlock()

	// 4. Unknown upstream returns 404
	req404, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/nonexistent", strings.NewReader(`{}`))
	req404.Header.Set("Authorization", "Bearer gw-client-e2e")
	resp404, err := http.DefaultClient.Do(req404)
	if err != nil {
		t.Fatal(err)
	}
	resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp404.StatusCode)
	}

	// 5. Verify webhook received only the deny event
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		whMu.Lock()
		n := len(whEvents)
		whMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	whMu.Lock()
	defer whMu.Unlock()
	if len(whEvents) != 1 || whEvents[0]["decision"] != "deny" {
		t.Errorf("expected 1 webhook deny event, got: %+v", whEvents)
	}
}
