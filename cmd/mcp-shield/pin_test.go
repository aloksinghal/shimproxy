package main

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mcp-shield/mcp-shield/pkg/integrity"
)

func TestGeneratePinForServer_AndVerify(t *testing.T) {
	tmp := t.TempDir()
	serverScript := filepath.Join(tmp, "mock_mcp.py")
	scriptBody := `#!/usr/bin/env python3
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[
            {"name":"read_note","description":"Read note","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":True}}
        ]}}), flush=True)
`
	if err := os.WriteFile(serverScript, []byte(scriptBody), 0755); err != nil {
		t.Fatalf("write mock server: %v", err)
	}

	pub, priv, err := integrity.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	signer, err := integrity.NewEd25519Signer(priv)
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}
	verifier, err := integrity.NewEd25519Verifier(pub)
	if err != nil {
		t.Fatalf("NewEd25519Verifier: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pin, err := generatePinForServer(ctx, "mock-mcp", serverScript, nil, false, nil, 1024*1024, signer)
	if err != nil {
		t.Fatalf("generatePinForServer failed: %v", err)
	}

	if pin.ServerName != "mock-mcp" || pin.BinarySHA256 == "" {
		t.Fatalf("unexpected pin metadata: %+v", pin)
	}
	if _, ok := pin.Tools["read_note"]; !ok {
		t.Fatalf("expected read_note in pinned tools: %+v", pin.Tools)
	}

	validator := integrity.NewPinValidator(verifier)
	if err := validator.VerifyBinary(serverScript, pin.BinarySHA256); err != nil {
		t.Errorf("VerifyBinary failed: %v", err)
	}
	if err := validator.VerifyManifestSignature(pin, true); err != nil {
		t.Errorf("VerifyManifestSignature failed: %v", err)
	}
}

func TestLoadHexKey_FileAndRaw(t *testing.T) {
	pub, _, err := integrity.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	hexStr := hex.EncodeToString(pub)

	// 1. Raw hex string
	gotRaw, err := loadHexKey(hexStr)
	if err != nil || hex.EncodeToString(gotRaw) != hexStr {
		t.Fatalf("loadHexKey raw failed: err=%v", err)
	}

	// 2. File path
	keyFile := filepath.Join(t.TempDir(), "pub.hex")
	if err := os.WriteFile(keyFile, []byte(hexStr+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gotFile, err := loadHexKey(keyFile)
	if err != nil || hex.EncodeToString(gotFile) != hexStr {
		t.Fatalf("loadHexKey file failed: err=%v", err)
	}
}
