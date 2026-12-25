package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/audit"
	"github.com/aloksinghal/shimproxy/pkg/boundary"
	"github.com/aloksinghal/shimproxy/pkg/config"
	"github.com/aloksinghal/shimproxy/pkg/integrity"
	"github.com/aloksinghal/shimproxy/pkg/proxy"
	"github.com/aloksinghal/shimproxy/pkg/remote"
	"github.com/aloksinghal/shimproxy/pkg/transport"
)

type commonRemoteFlags struct {
	upstreamURL       string
	allowHosts        string
	allowInsecureHTTP bool
	allowPrivateIPs   bool
	authTokenEnv      string
	authTokenFile     string
	headerEnvList     string
	maxSize           int64
	timeout           time.Duration
	workspaceList     string
	auditLogPath      string
	auditWebhookURL   string
	auditWebhookToken string
	auditOnlyDenies   bool
	logTag            string
	pinFilePath       string
	pubKeySpec        string
	requireSignature  bool
	gateDestructive   bool
	wrapUntrusted     bool
}

func (c *commonRemoteFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.upstreamURL, "upstream", "", "Target remote Streamable HTTP MCP server URL (https://...)")
	fs.StringVar(&c.allowHosts, "allow-hosts", "", "Comma-separated upstream host allowlist (exact or *.example.com)")
	fs.BoolVar(&c.allowInsecureHTTP, "allow-insecure-http", false, "Allow plain http:// upstream URLs (for local development/testing only)")
	fs.BoolVar(&c.allowPrivateIPs, "allow-private-ips", false, "Allow private/loopback/link-local upstream IPs (for local development/testing only)")
	fs.StringVar(&c.authTokenEnv, "auth-token-env", "", "Env var name containing outbound Bearer token to inject")
	fs.StringVar(&c.authTokenFile, "auth-token-file", "", "File path containing outbound Bearer token to inject")
	fs.StringVar(&c.headerEnvList, "header-env", "", "Comma-separated Header=ENV_VAR pairs to inject on outbound requests")
	fs.Int64Var(&c.maxSize, "max-size", transport.DefaultMaxMessageSize, "Maximum JSON-RPC message/event size in bytes")
	fs.DurationVar(&c.timeout, "timeout", 60*time.Second, "Upstream HTTP request timeout")
	fs.StringVar(&c.workspaceList, "workspace", "", "Comma-separated workspace root(s) for os.OpenRoot boundary confinement")
	fs.StringVar(&c.auditLogPath, "audit-log", "", "Path to structured NDJSON audit log file")
	fs.StringVar(&c.auditWebhookURL, "audit-webhook", "", "Optional HTTP webhook URL to stream audit records")
	fs.StringVar(&c.auditWebhookToken, "audit-webhook-token-env", "", "Optional env var containing Bearer token for audit webhook")
	fs.BoolVar(&c.auditOnlyDenies, "audit-only-denies", false, "Only forward decision=deny records to audit webhook")
	fs.StringVar(&c.logTag, "tag", "mcp-shield-remote", "Identifier tag for audit logging")
	fs.StringVar(&c.pinFilePath, "pin-file", "", "Path to JSON cryptographic ServerPin manifest")
	fs.StringVar(&c.pubKeySpec, "pubkey", "", "Hex-encoded Ed25519 public key or file path")
	fs.BoolVar(&c.requireSignature, "require-signature", false, "Fail closed if ServerPin lacks a valid Ed25519 signature")
	fs.BoolVar(&c.gateDestructive, "gate-destructive", false, "Fail closed on destructive tools without client elicitation")
	fs.BoolVar(&c.wrapUntrusted, "wrap-untrusted", true, "Wrap MCP tool outputs in untrusted-data boundaries")
}

func (c *commonRemoteFlags) buildComponents() (remote.SSRFPolicy, *remote.AuthInjector, *proxy.Mediator, func(), error) {
	if c.upstreamURL == "" {
		return remote.SSRFPolicy{}, nil, nil, nil, errors.New("-upstream URL is required")
	}

	ssrf := remote.SSRFPolicy{
		AllowInsecureHTTP: c.allowInsecureHTTP,
		AllowPrivateIPs:   c.allowPrivateIPs,
		AllowedHosts:      splitCSV(c.allowHosts),
	}

	auth, err := remote.NewAuthInjector(remote.AuthConfig{
		BearerTokenEnv:  c.authTokenEnv,
		BearerTokenFile: c.authTokenFile,
		HeaderEnvSpecs:  splitCSV(c.headerEnvList),
	})
	if err != nil {
		return ssrf, nil, nil, nil, err
	}

	var cleanups []func()
	cleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	auditLogger, auditCleanup, err := buildAuditLogger(c.auditLogPath, c.auditWebhookURL, c.auditWebhookToken, c.auditOnlyDenies, c.logTag)
	if err != nil {
		cleanup()
		return ssrf, nil, nil, nil, err
	}
	cleanups = append(cleanups, auditCleanup)

	mediator, medCleanup, err := buildMediator(
		splitCSV(c.workspaceList),
		c.pinFilePath, c.pubKeySpec, c.requireSignature,
		c.gateDestructive, c.wrapUntrusted, auditLogger,
	)
	if err != nil {
		cleanup()
		return ssrf, nil, nil, nil, err
	}
	cleanups = append(cleanups, medCleanup)

	return ssrf, auth, mediator, cleanup, nil
}

func buildAuditLogger(filePath, webhookURL, webhookTokenEnv string, onlyDenies bool, tag string) (*audit.Logger, func(), error) {
	var (
		file   *os.File
		clean  []func()
		logger *audit.Logger
	)
	cleanup := func() {
		for i := len(clean) - 1; i >= 0; i-- {
			clean[i]()
		}
	}
	if filePath != "" {
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to open audit log %s: %w", filePath, err)
		}
		file = f
		clean = append(clean, func() { _ = f.Close() })
	}
	if file != nil || webhookURL != "" {
		var w io.Writer
		if file != nil {
			w = file
		}
		logger = audit.NewLogger(w, tag)
	}
	if webhookURL != "" {
		var tok string
		if webhookTokenEnv != "" {
			tok = os.Getenv(webhookTokenEnv)
		}
		exp, err := audit.NewWebhookExporter(audit.WebhookOptions{
			URL:         webhookURL,
			BearerToken: tok,
			OnlyDenies:  onlyDenies,
		})
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		logger.AddSink(exp)
		clean = append(clean, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = exp.Close(ctx)
		})
	}
	return logger, cleanup, nil
}

func buildMediator(
	workspaces []string,
	pinFilePath, pubKeySpec string,
	requireSignature, gateDestructive, wrapUntrusted bool,
	auditLogger *audit.Logger,
) (*proxy.Mediator, func(), error) {
	var clean []func()
	cleanup := func() {
		for i := len(clean) - 1; i >= 0; i-- {
			clean[i]()
		}
	}

	var wsBoundary *boundary.WorkspaceBoundary
	if len(workspaces) > 0 {
		b, err := boundary.NewWorkspaceBoundary(workspaces)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("failed to initialize os.OpenRoot boundary: %w", err)
		}
		wsBoundary = b
		clean = append(clean, func() { _ = b.Close() })
	}

	var verifiers []integrity.Verifier
	if pubKeySpec != "" {
		rawPub, err := loadHexKey(pubKeySpec)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("invalid -pubkey: %w", err)
		}
		v, err := integrity.NewEd25519Verifier(ed25519.PublicKey(rawPub))
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("invalid Ed25519 public key: %w", err)
		}
		verifiers = append(verifiers, v)
	}
	pinValidator := integrity.NewPinValidator(verifiers...)

	var serverPin *integrity.ServerPin
	if pinFilePath != "" {
		rawPin, err := os.ReadFile(pinFilePath)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("failed to read pin file %s: %w", pinFilePath, err)
		}
		var sp integrity.ServerPin
		if err := json.Unmarshal(rawPin, &sp); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("invalid pin file %s: %w", pinFilePath, err)
		}
		if err := pinValidator.VerifyManifestSignature(&sp, requireSignature); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("pin manifest signature invalid: %w", err)
		}
		serverPin = &sp
	}

	med := proxy.NewMediator(proxy.Options{
		Boundary:                 wsBoundary,
		PinValidator:             pinValidator,
		ServerPin:                serverPin,
		RequirePin:               serverPin != nil,
		RequireSignature:         requireSignature,
		EnforceDestructiveGating: gateDestructive,
		WrapUntrustedOutputs:     wrapUntrusted,
		AuditLogger:              auditLogger,
	})
	return med, cleanup, nil
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var (
		common          commonRemoteFlags
		configPath      string
		listenAddr      string
		mountPath       string
		inboundTokenEnv string
		inboundKeyEnv   string
	)
	common.register(fs)
	fs.StringVar(&configPath, "config", "", "Path to declarative multi-upstream shimproxy.json config")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8080", "Local address to bind the Streamable HTTP reverse proxy")
	fs.StringVar(&mountPath, "path", "/mcp", "HTTP endpoint path to expose")
	fs.StringVar(&inboundTokenEnv, "inbound-token-env", "", "Env var name containing required inbound Bearer token")
	fs.StringVar(&inboundKeyEnv, "inbound-api-key-env", "", "Env var name containing required inbound X-API-Key header")
	_ = fs.Parse(args)

	if configPath != "" {
		runServeConfig(configPath, listenAddr)
		return
	}

	ssrf, auth, mediator, cleanup, err := common.buildComponents()
	if err != nil {
		log.Fatalf("[mcp-shield serve] %v", err)
	}
	defer cleanup()

	inbound, err := remote.NewInboundAuth(remote.InboundAuthConfig{
		BearerTokenEnv: inboundTokenEnv,
		APIKeyEnv:      inboundKeyEnv,
	})
	if err != nil {
		log.Fatalf("[mcp-shield serve] %v", err)
	}

	handler, err := remote.NewHandler(remote.HandlerOptions{
		UpstreamURL: common.upstreamURL,
		SSRF:        ssrf,
		Auth:        auth,
		Mediator:    mediator,
		MaxSize:     common.maxSize,
		Timeout:     common.timeout,
	})
	if err != nil {
		log.Fatalf("[mcp-shield serve] %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle(mountPath, inbound.Middleware(handler))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	serveHTTP(listenAddr, mux, fmt.Sprintf("http://%s%s -> %s (injected headers: %v)",
		listenAddr, mountPath, common.upstreamURL, auth.HeaderNames()))
}

func runServeConfig(configPath, listenOverride string) {
	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("[mcp-shield serve] %v", err)
	}
	if listenOverride != "" && listenOverride != "127.0.0.1:8080" {
		cfg.Listen = listenOverride
	}

	inbound, err := remote.NewInboundAuth(remote.InboundAuthConfig{
		BearerTokenEnv:  cfg.InboundAuth.BearerTokenEnv,
		BearerTokenFile: cfg.InboundAuth.BearerTokenFile,
		APIKeyHeader:    cfg.InboundAuth.APIKeyHeader,
		APIKeyEnv:       cfg.InboundAuth.APIKeyEnv,
	})
	if err != nil {
		log.Fatalf("[mcp-shield serve] %v", err)
	}

	var broker remote.TokenBroker
	if cfg.Broker != nil && cfg.Broker.URL != "" {
		var bTok string
		if cfg.Broker.AuthTokenEnv != "" {
			bTok = os.Getenv(cfg.Broker.AuthTokenEnv)
		}
		hb, err := remote.NewHTTPBroker(remote.HTTPBrokerOptions{
			URL:         cfg.Broker.URL,
			BearerToken: bTok,
			SSRF: remote.SSRFPolicy{
				AllowInsecureHTTP: cfg.Broker.AllowInsecureHTTP,
				AllowPrivateIPs:   cfg.Broker.AllowPrivateIPs,
				AllowedHosts:      cfg.Broker.AllowHosts,
			},
		})
		if err != nil {
			log.Fatalf("[mcp-shield serve] token broker init failed: %v", err)
		}
		broker = hb
	}

	var oidcVerifier *remote.OIDCVerifier
	if cfg.InboundAuth.OIDC != nil {
		ov, err := remote.NewOIDCVerifier(remote.OIDCConfig{
			Issuer:    cfg.InboundAuth.OIDC.Issuer,
			Audience:  cfg.InboundAuth.OIDC.Audience,
			JWKSURL:   cfg.InboundAuth.OIDC.JWKSURL,
			RoleClaim: cfg.InboundAuth.OIDC.RoleClaim,
			SSRF: remote.SSRFPolicy{
				AllowInsecureHTTP: cfg.InboundAuth.OIDC.AllowInsecureHTTP,
				AllowPrivateIPs:   cfg.InboundAuth.OIDC.AllowPrivateIPs,
				AllowedHosts:      cfg.InboundAuth.OIDC.AllowHosts,
			},
		})
		if err != nil {
			log.Fatalf("[mcp-shield serve] OIDC init failed: %v", err)
		}
		oidcVerifier = ov
	}

	var cleanups []func()
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()

	routes := make(map[string]http.Handler, len(cfg.Upstreams))
	for name, up := range cfg.Upstreams {
		allowHTTP := cfg.Defaults.AllowInsecureHTTP
		if up.AllowInsecureHTTP != nil {
			allowHTTP = *up.AllowInsecureHTTP
		}
		allowPriv := cfg.Defaults.AllowPrivateIPs
		if up.AllowPrivateIPs != nil {
			allowPriv = *up.AllowPrivateIPs
		}
		wrap := *cfg.Defaults.WrapUntrusted
		if up.WrapUntrusted != nil {
			wrap = *up.WrapUntrusted
		}
		gate := cfg.Defaults.GateDestructive
		if up.GateDestructive != nil {
			gate = *up.GateDestructive
		}
		maxSize := cfg.Defaults.MaxSizeBytes
		if up.MaxSizeBytes > 0 {
			maxSize = up.MaxSizeBytes
		}
		timeoutSec := cfg.Defaults.TimeoutSeconds
		if up.TimeoutSeconds > 0 {
			timeoutSec = up.TimeoutSeconds
		}
		workspaces := cfg.Defaults.Workspaces
		if len(up.Workspaces) > 0 {
			workspaces = up.Workspaces
		}

		auditLogger, aClean, err := buildAuditLogger(cfg.Audit.File, cfg.Audit.WebhookURL, cfg.Audit.WebhookTokenEnv, cfg.Audit.OnlyDenies, name)
		if err != nil {
			log.Fatalf("[mcp-shield serve] upstream %q audit init failed: %v", name, err)
		}
		cleanups = append(cleanups, aClean)

		med, mClean, err := buildMediator(workspaces, up.PinFile, up.PubKey, up.RequireSignature, gate, wrap, auditLogger)
		if err != nil {
			log.Fatalf("[mcp-shield serve] upstream %q mediator init failed: %v", name, err)
		}
		cleanups = append(cleanups, mClean)

		auth, err := remote.NewAuthInjector(remote.AuthConfig{
			BearerTokenEnv:  up.AuthTokenEnv,
			BearerTokenFile: up.AuthTokenFile,
			HeaderEnvSpecs:  up.HeaderEnv,
		})
		if err != nil {
			log.Fatalf("[mcp-shield serve] upstream %q auth init failed: %v", name, err)
		}

		h, err := remote.NewHandler(remote.HandlerOptions{
			ServerName:  name,
			UpstreamURL: up.URL,
			SSRF: remote.SSRFPolicy{
				AllowInsecureHTTP: allowHTTP,
				AllowPrivateIPs:   allowPriv,
				AllowedHosts:      up.AllowHosts,
			},
			Auth:     auth,
			Broker:   broker,
			Mediator: med,
			MaxSize:  maxSize,
			Timeout:  time.Duration(timeoutSec) * time.Second,
		})
		if err != nil {
			log.Fatalf("[mcp-shield serve] upstream %q handler init failed: %v", name, err)
		}
		routes[name] = h
	}

	gw := remote.NewGateway(cfg.BasePath, routes, inbound)
	if oidcVerifier != nil {
		gw.SetOIDC(oidcVerifier)
	}
	serveHTTP(cfg.Listen, gw.Handler(), fmt.Sprintf("http://%s%s/<server> (%d upstreams, inboundAuth=%v, oidc=%v, broker=%v)",
		cfg.Listen, cfg.BasePath, len(routes), inbound.Enabled(), oidcVerifier != nil, broker != nil))
}

func serveHTTP(addr string, handler http.Handler, desc string) {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[mcp-shield serve] listening on %s", desc)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		log.Fatalf("[mcp-shield serve] server error: %v", err)
	}
}

func runBridge(args []string) {
	fs := flag.NewFlagSet("bridge", flag.ExitOnError)
	var common commonRemoteFlags
	common.register(fs)
	_ = fs.Parse(args)

	ssrf, auth, mediator, cleanup, err := common.buildComponents()
	if err != nil {
		log.Fatalf("[mcp-shield bridge] %v", err)
	}
	defer cleanup()

	client, err := remote.NewClient(remote.ClientOptions{
		UpstreamURL: common.upstreamURL,
		SSRF:        ssrf,
		Auth:        auth,
		Mediator:    mediator,
		MaxSize:     common.maxSize,
		Timeout:     common.timeout,
	})
	if err != nil {
		log.Fatalf("[mcp-shield bridge] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.CloseSession(closeCtx)
	}()

	stdio := transport.NewStdioTransport(os.Stdin, os.Stdout, common.maxSize)

	for {
		msg, err := stdio.ReadMessage(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return
			}
			if errors.Is(err, transport.ErrPayloadTooLarge) || errors.Is(err, transport.ErrInvalidUTF8) {
				if respBytes, mErr := transport.NewParseErrorResponse(err.Error()).Marshal(); mErr == nil {
					_ = stdio.WriteMessage(ctx, respBytes)
				}
				continue
			}
			log.Fatalf("[mcp-shield bridge] stdin read error: %v", err)
		}

		resps, err := client.SendMessage(ctx, msg)
		if err != nil {
			if respBytes, mErr := transport.NewErrorResponse(nil, transport.CodeInternalError, "Remote upstream error", err.Error()).Marshal(); mErr == nil {
				_ = stdio.WriteMessage(ctx, respBytes)
			}
			continue
		}

		for _, resp := range resps {
			if err := stdio.WriteMessage(ctx, resp); err != nil {
				log.Fatalf("[mcp-shield bridge] stdout write error: %v", err)
			}
		}
	}
}
