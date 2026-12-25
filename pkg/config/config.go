package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/aloksinghal/shimproxy/pkg/transport"
)

// OIDCConfig configures inbound OIDC/JWT verification for multi-tenant gateways.
type OIDCConfig struct {
	Issuer            string   `json:"issuer"`
	Audience          string   `json:"audience"`
	JWKSURL           string   `json:"jwksUrl,omitempty"`
	RoleClaim         string   `json:"roleClaim,omitempty"`
	AllowHosts        []string `json:"allowHosts,omitempty"`
	AllowInsecureHTTP bool     `json:"allowInsecureHttp,omitempty"`
	AllowPrivateIPs   bool     `json:"allowPrivateIps,omitempty"`
}

// BrokerConfig configures an external HTTP token broker for per-principal upstream tokens.
type BrokerConfig struct {
	URL               string   `json:"url"`
	AuthTokenEnv      string   `json:"authTokenEnv,omitempty"`
	AllowHosts        []string `json:"allowHosts,omitempty"`
	AllowInsecureHTTP bool     `json:"allowInsecureHttp,omitempty"`
	AllowPrivateIPs   bool     `json:"allowPrivateIps,omitempty"`
}

// InboundAuthConfig configures authentication required from clients calling the gateway.
type InboundAuthConfig struct {
	BearerTokenEnv  string      `json:"bearerTokenEnv,omitempty"`
	BearerTokenFile string      `json:"bearerTokenFile,omitempty"`
	APIKeyHeader    string      `json:"apiKeyHeader,omitempty"`
	APIKeyEnv       string      `json:"apiKeyEnv,omitempty"`
	OIDC            *OIDCConfig `json:"oidc,omitempty"`
}

// AuditConfig configures local NDJSON and optional HTTP webhook audit logging.
type AuditConfig struct {
	File            string `json:"file,omitempty"`
	WebhookURL      string `json:"webhookUrl,omitempty"`
	WebhookTokenEnv string `json:"webhookTokenEnv,omitempty"`
	OnlyDenies      bool   `json:"onlyDenies,omitempty"`
}

// DefaultsConfig defines baseline security settings inherited by each upstream.
type DefaultsConfig struct {
	MaxSizeBytes      int64    `json:"maxSizeBytes,omitempty"`
	TimeoutSeconds    int      `json:"timeoutSeconds,omitempty"`
	WrapUntrusted     *bool    `json:"wrapUntrusted,omitempty"`
	GateDestructive   bool     `json:"gateDestructive,omitempty"`
	Workspaces        []string `json:"workspaces,omitempty"`
	AllowInsecureHTTP bool     `json:"allowInsecureHttp,omitempty"`
	AllowPrivateIPs   bool     `json:"allowPrivateIps,omitempty"`
}

// UpstreamConfig defines a single remote MCP server exposed via /mcp/<name>.
type UpstreamConfig struct {
	URL               string   `json:"url"`
	AllowHosts        []string `json:"allowHosts,omitempty"`
	AllowInsecureHTTP *bool    `json:"allowInsecureHttp,omitempty"`
	AllowPrivateIPs   *bool    `json:"allowPrivateIps,omitempty"`
	AuthTokenEnv      string   `json:"authTokenEnv,omitempty"`
	AuthTokenFile     string   `json:"authTokenFile,omitempty"`
	HeaderEnv         []string `json:"headerEnv,omitempty"`
	PinFile           string   `json:"pinFile,omitempty"`
	PubKey            string   `json:"pubkey,omitempty"`
	RequireSignature  bool     `json:"requireSignature,omitempty"`
	Workspaces        []string `json:"workspaces,omitempty"`
	GateDestructive   *bool    `json:"gateDestructive,omitempty"`
	WrapUntrusted     *bool    `json:"wrapUntrusted,omitempty"`
	MaxSizeBytes      int64    `json:"maxSizeBytes,omitempty"`
	TimeoutSeconds    int      `json:"timeoutSeconds,omitempty"`
}

// Config is the declarative configuration schema (shimproxy.json) for multi-upstream gateways.
type Config struct {
	Listen      string                    `json:"listen,omitempty"`
	BasePath    string                    `json:"basePath,omitempty"`
	InboundAuth InboundAuthConfig         `json:"inboundAuth,omitempty"`
	Broker      *BrokerConfig             `json:"broker,omitempty"`
	Audit       AuditConfig               `json:"audit,omitempty"`
	Defaults    DefaultsConfig            `json:"defaults,omitempty"`
	Upstreams   map[string]UpstreamConfig `json:"upstreams"`
}

// Load reads and validates a declarative JSON configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes and validates raw JSON config bytes, applying safe defaults.
func Parse(raw []byte) (*Config, error) {
	cfg := &Config{
		Listen:   "127.0.0.1:8080",
		BasePath: "/mcp",
		Defaults: DefaultsConfig{
			MaxSizeBytes:   transport.DefaultMaxMessageSize,
			TimeoutSeconds: 60,
		},
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("invalid config JSON: %w", err)
	}

	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8080"
	}
	if cfg.BasePath == "" {
		cfg.BasePath = "/mcp"
	}
	if !strings.HasPrefix(cfg.BasePath, "/") {
		cfg.BasePath = "/" + cfg.BasePath
	}
	cfg.BasePath = strings.TrimRight(cfg.BasePath, "/")
	if cfg.Defaults.MaxSizeBytes <= 0 {
		cfg.Defaults.MaxSizeBytes = transport.DefaultMaxMessageSize
	}
	if cfg.Defaults.TimeoutSeconds <= 0 {
		cfg.Defaults.TimeoutSeconds = 60
	}
	if cfg.Defaults.WrapUntrusted == nil {
		t := true
		cfg.Defaults.WrapUntrusted = &t
	}

	if len(cfg.Upstreams) == 0 {
		return nil, fmt.Errorf("config must define at least one upstream")
	}
	for name, up := range cfg.Upstreams {
		if name == "" || strings.ContainsAny(name, "/\\ \t") {
			return nil, fmt.Errorf("invalid upstream route name %q", name)
		}
		if strings.TrimSpace(up.URL) == "" {
			return nil, fmt.Errorf("upstream %q missing url", name)
		}
	}

	return cfg, nil
}
