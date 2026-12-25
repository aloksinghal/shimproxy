package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWrapAndUnwrapConfigFile(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "mcp_config.json")
	orig := `{
  "mcpServers": {
    "local-fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/work"]
    },
    "remote-api": {
      "url": "https://mcp.example.com/mcp"
    },
    "already-shielded": {
      "command": "/usr/local/bin/mcp-shield",
      "args": ["--", "node", "server.js"]
    }
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}

	wrapped, skipped, err := wrapConfigFile(cfgPath, "/opt/bin/mcp-shield", "/tmp/audit.ndjson")
	if err != nil {
		t.Fatalf("wrapConfigFile: %v", err)
	}
	if wrapped != 2 || skipped != 1 {
		t.Fatalf("expected wrapped=2 skipped=1, got wrapped=%d skipped=%d", wrapped, skipped)
	}

	// Verify wrapped output
	data, _ := os.ReadFile(cfgPath)
	var doc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
			URL     string   `json:"url"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal wrapped: %v", err)
	}
	if doc.MCPServers["local-fs"].Command != "/opt/bin/mcp-shield" {
		t.Errorf("local-fs not wrapped: %+v", doc.MCPServers["local-fs"])
	}
	rem := doc.MCPServers["remote-api"]
	if rem.Command != "/opt/bin/mcp-shield" || rem.URL != "" || len(rem.Args) == 0 || rem.Args[0] != "bridge" {
		t.Errorf("remote-api not wrapped as bridge: %+v", rem)
	}

	// Second wrap must be idempotent
	w2, s2, err := wrapConfigFile(cfgPath, "/opt/bin/mcp-shield", "/tmp/audit.ndjson")
	if err != nil || w2 != 0 || s2 != 3 {
		t.Fatalf("expected idempotent wrap (0, 3), got (%d, %d), err=%v", w2, s2, err)
	}

	// Unwrap restores exact original bytes
	if err := unwrapConfigFile(cfgPath); err != nil {
		t.Fatalf("unwrapConfigFile: %v", err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Errorf("restored config mismatch:\ngot:\n%s\nwant:\n%s", string(restored), orig)
	}
}
