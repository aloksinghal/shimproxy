package remote

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

// Gateway routes requests under basePath/<server-name> to isolated remote
// MCP Handler instances, optionally protected by InboundAuth and/or OIDCVerifier.
type Gateway struct {
	basePath    string
	routes      map[string]http.Handler
	inboundAuth *InboundAuth
	oidc        *OIDCVerifier
}

// SetOIDC configures OIDC/JWT inbound authentication on the gateway.
func (g *Gateway) SetOIDC(v *OIDCVerifier) {
	g.oidc = v
}

// NewGateway constructs a multi-upstream MCP Gateway.
func NewGateway(basePath string, routes map[string]http.Handler, inboundAuth *InboundAuth) *Gateway {
	if basePath == "" {
		basePath = "/mcp"
	}
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	basePath = strings.TrimRight(basePath, "/")

	copied := make(map[string]http.Handler, len(routes))
	for k, v := range routes {
		copied[k] = v
	}
	return &Gateway{
		basePath:    basePath,
		routes:      copied,
		inboundAuth: inboundAuth,
	}
}

// Handler returns the root http.Handler including /healthz (unauthenticated),
// /servers, and <basePath>/<name> (authenticated when InboundAuth is enabled).
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	protected := http.NewServeMux()
	protected.HandleFunc("/servers", g.handleListServers)
	protected.HandleFunc(g.basePath+"/", g.handleRoute)

	var authed http.Handler = protected
	if g.oidc != nil {
		authed = g.oidc.Middleware(authed)
		if g.inboundAuth != nil {
			authed = g.inboundAuth.APIKeyMiddleware(authed)
		}
	} else if g.inboundAuth != nil && g.inboundAuth.Enabled() {
		authed = g.inboundAuth.Middleware(authed)
	}
	mux.Handle("/servers", authed)
	mux.Handle(g.basePath+"/", authed)
	return mux
}

func (g *Gateway) handleListServers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	names := make([]string, 0, len(g.routes))
	for name := range g.routes {
		names = append(names, name)
	}
	sort.Strings(names)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"servers": names})
}

func (g *Gateway) handleRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, g.basePath+"/")
	name, _, _ := strings.Cut(rest, "/")
	handler, ok := g.routes[name]
	if !ok {
		http.Error(w, "unknown MCP upstream", http.StatusNotFound)
		return
	}
	handler.ServeHTTP(w, r)
}
