package config

import (
	"testing"
)

func TestParse_DefaultsAndValidation(t *testing.T) {
	raw := []byte(`{
		"upstreams": {
			"github": {
				"url": "https://api.githubcopilot.com/mcp",
				"allowHosts": ["api.githubcopilot.com"],
				"authTokenEnv": "GH_TOKEN"
			}
		}
	}`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:8080" {
		t.Errorf("unexpected default listen: %q", cfg.Listen)
	}
	if cfg.BasePath != "/mcp" {
		t.Errorf("unexpected default basePath: %q", cfg.BasePath)
	}
	if cfg.Defaults.WrapUntrusted == nil || !*cfg.Defaults.WrapUntrusted {
		t.Errorf("expected wrapUntrusted default true")
	}

	// Missing upstreams must fail
	if _, err := Parse([]byte(`{"upstreams":{}}`)); err == nil {
		t.Error("expected error for empty upstreams")
	}

	// Invalid route name with slash must fail
	if _, err := Parse([]byte(`{"upstreams":{"bad/name":{"url":"https://example.com/mcp"}}}`)); err == nil {
		t.Error("expected error for invalid route name")
	}
}
