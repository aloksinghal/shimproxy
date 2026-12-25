package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aloksinghal/shimproxy/pkg/audit"
	"github.com/aloksinghal/shimproxy/pkg/proxy"
	"github.com/aloksinghal/shimproxy/pkg/transport"
)

// HandlerOptions configures the Streamable HTTP reverse proxy Handler.
type HandlerOptions struct {
	ServerName  string
	UpstreamURL string
	SSRF        SSRFPolicy
	Auth        *AuthInjector
	Broker      TokenBroker
	Mediator    *proxy.Mediator
	MaxSize     int64
	Timeout     time.Duration
}

// Handler is an http.Handler implementing a hardened Streamable HTTP reverse proxy
// for a remote MCP server.
type Handler struct {
	serverName  string
	upstreamURL *url.URL
	httpClient  *http.Client
	auth        *AuthInjector
	broker      TokenBroker
	mediator    *proxy.Mediator
	maxSize     int64
}

// NewHandler validates UpstreamURL against SSRF policy and returns an http.Handler.
func NewHandler(opts HandlerOptions) (*Handler, error) {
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

	return &Handler{
		serverName:  opts.ServerName,
		upstreamURL: u,
		httpClient:  opts.SSRF.NewSafeHTTPClient(timeout),
		auth:        opts.Auth,
		broker:      opts.Broker,
		mediator:    mediator,
		maxSize:     maxSize,
	}, nil
}

func (h *Handler) applyOutboundAuth(ctx context.Context, req *http.Request) error {
	StripClientAuth(req.Header)
	h.auth.Apply(req)
	if h.broker != nil {
		id, _ := audit.IdentityFromContext(ctx)
		tok, err := h.broker.Token(ctx, id, h.serverName)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		h.handlePost(w, r)
	case http.MethodGet:
		h.handleGet(w, r)
	case http.MethodDelete:
		h.handleDelete(w, r)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(r.Body, h.maxSize)
	if err != nil {
		writeJSONRPCError(w, http.StatusRequestEntityTooLarge, nil, transport.CodeParseError, err.Error())
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || !utf8.Valid(trimmed) {
		writeJSONRPCError(w, http.StatusBadRequest, nil, transport.CodeParseError, transport.ErrInvalidUTF8.Error())
		return
	}

	forwardMsg, errResp, call := h.mediator.InspectClientCall(r.Context(), trimmed)
	if errResp != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(errResp)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.upstreamURL.String(), bytes.NewReader(forwardMsg))
	if err != nil {
		writeJSONRPCError(w, http.StatusInternalServerError, nil, transport.CodeInternalError, err.Error())
		return
	}

	copySafeMCPHeaders(outReq.Header, r.Header)
	outReq.Header.Set("Content-Type", "application/json")
	if outReq.Header.Get("Accept") == "" {
		outReq.Header.Set("Accept", "application/json, text/event-stream")
	}
	if err := h.applyOutboundAuth(r.Context(), outReq); err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBrokerDenied) {
			status = http.StatusForbidden
		}
		writeJSONRPCError(w, status, nil, transport.CodeSecurityDenied, err.Error())
		return
	}

	resp, err := h.httpClient.Do(outReq)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, nil, transport.CodeInternalError, fmt.Sprintf("upstream request failed: %v", err))
		return
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		w.WriteHeader(resp.StatusCode)
		return
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)

		_ = forEachSSEEvent(resp.Body, h.maxSize, func(ev sseEvent) error {
			ev.data = h.mediator.InspectServerCall(r.Context(), call, ev.data)
			if err := writeSSEEvent(w, ev); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			return nil
		})
		return
	}

	respBody, err := readBoundedBody(resp.Body, h.maxSize)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, nil, transport.CodeParseError, err.Error())
		return
	}
	if len(bytes.TrimSpace(respBody)) > 0 {
		if !utf8.Valid(respBody) {
			writeJSONRPCError(w, http.StatusBadGateway, nil, transport.CodeParseError, transport.ErrInvalidUTF8.Error())
			return
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			respBody = h.mediator.InspectServerCall(r.Context(), call, bytes.TrimSpace(respBody))
		}
	}

	if resp.Header.Get("Content-Type") != "" {
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	outReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, h.upstreamURL.String(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	copySafeMCPHeaders(outReq.Header, r.Header)
	outReq.Header.Set("Accept", "text/event-stream")
	if lastID := r.Header.Get("Last-Event-ID"); lastID != "" {
		outReq.Header.Set("Last-Event-ID", lastID)
	}
	if err := h.applyOutboundAuth(r.Context(), outReq); err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBrokerDenied) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}

	resp, err := h.httpClient.Do(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream request failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		w.WriteHeader(resp.StatusCode)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)

	_ = forEachSSEEvent(resp.Body, h.maxSize, func(ev sseEvent) error {
		ev.data = h.mediator.InspectServerMessage(r.Context(), ev.data)
		if err := writeSSEEvent(w, ev); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	})
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	outReq, err := http.NewRequestWithContext(r.Context(), http.MethodDelete, h.upstreamURL.String(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	copySafeMCPHeaders(outReq.Header, r.Header)
	if err := h.applyOutboundAuth(r.Context(), outReq); err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBrokerDenied) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}

	resp, err := h.httpClient.Do(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream request failed: %v", err), http.StatusBadGateway)
		return
	}
	_ = resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}

func copySafeMCPHeaders(dst, src http.Header) {
	for _, key := range []string{"Mcp-Session-Id", "MCP-Protocol-Version", "Accept"} {
		if val := src.Get(key); val != "" {
			dst.Set(key, val)
		}
	}
}

func writeJSONRPCError(w http.ResponseWriter, status int, id any, code transport.ErrorCode, data string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := transport.NewErrorResponse(id, code, "Parse error", data).Marshal()
	_, _ = w.Write(b)
}
