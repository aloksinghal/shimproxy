package remote

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aloksinghal/shimproxy/pkg/proxy"
	"github.com/aloksinghal/shimproxy/pkg/transport"
)

// ClientOptions configures a Streamable HTTP remote MCP client bridge.
type ClientOptions struct {
	UpstreamURL string
	SSRF        SSRFPolicy
	Auth        *AuthInjector
	Mediator    *proxy.Mediator
	MaxSize     int64
	Timeout     time.Duration
}

// Client bridges JSON-RPC messages over Streamable HTTP to a remote MCP server
// while enforcing SSRF protection, outbound auth injection, payload bounds,
// UTF-8 validation, and the proxy.Mediator security pipeline.
type Client struct {
	upstreamURL *url.URL
	httpClient  *http.Client
	auth        *AuthInjector
	mediator    *proxy.Mediator
	maxSize     int64

	mu        sync.Mutex
	sessionID string
}

// NewClient validates UpstreamURL against SSRF policy and returns a Client.
func NewClient(opts ClientOptions) (*Client, error) {
	u, err := opts.SSRF.ParseAndValidateURL(opts.UpstreamURL)
	if err != nil {
		return nil, err
	}
	maxSize := opts.MaxSize
	if maxSize <= 0 {
		maxSize = transport.DefaultMaxMessageSize
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	mediator := opts.Mediator
	if mediator == nil {
		mediator = proxy.NewMediator(proxy.Options{WrapUntrustedOutputs: true})
	}

	return &Client{
		upstreamURL: u,
		httpClient:  opts.SSRF.NewSafeHTTPClient(timeout),
		auth:        opts.Auth,
		mediator:    mediator,
		maxSize:     maxSize,
	}, nil
}

// SendMessage mediates an outbound JSON-RPC message, posts it to the remote MCP
// server, and returns zero or more mediated JSON-RPC response frames.
func (c *Client) SendMessage(ctx context.Context, raw []byte) ([][]byte, error) {
	if int64(len(raw)) > c.maxSize {
		return nil, transport.ErrPayloadTooLarge
	}
	if !utf8.Valid(raw) {
		return nil, transport.ErrInvalidUTF8
	}

	forwardMsg, errResp, call := c.mediator.InspectClientCall(ctx, raw)
	if errResp != nil {
		return [][]byte{errResp}, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.upstreamURL.String(), bytes.NewReader(forwardMsg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	c.auth.Apply(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if newSID := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); newSID != "" {
		c.mu.Lock()
		c.sessionID = newSID
		c.mu.Unlock()
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := readBoundedBody(resp.Body, 4096)
		return nil, fmt.Errorf("upstream MCP server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/event-stream") {
		var out [][]byte
		err := forEachSSEEvent(resp.Body, c.maxSize, func(ev sseEvent) error {
			mediated := c.mediator.InspectServerCall(ctx, call, ev.data)
			out = append(out, mediated)
			return nil
		})
		if err != nil {
			return nil, err
		}
		return out, nil
	}

	body, err := readBoundedBody(resp.Body, c.maxSize)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if !utf8.Valid(trimmed) {
		return nil, transport.ErrInvalidUTF8
	}

	mediated := c.mediator.InspectServerCall(ctx, call, trimmed)
	return [][]byte{mediated}, nil
}

// CloseSession sends HTTP DELETE to terminate an active MCP session if one exists.
func (c *Client) CloseSession(ctx context.Context) error {
	c.mu.Lock()
	sid := c.sessionID
	c.sessionID = ""
	c.mu.Unlock()
	if sid == "" {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.upstreamURL.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Mcp-Session-Id", sid)
	c.auth.Apply(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}
