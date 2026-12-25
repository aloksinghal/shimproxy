# Deployment & Usage Guide (`shimproxy` / `mcp-shield`)

This guide walks through deploying `mcp-shield` for both **developer environments** (laptops running Antigravity, Cursor, or Claude Desktop) and **production agent workloads** (a centralized Streamable HTTP gateway protecting remote MCP servers).

---

## 1. Install `mcp-shield`

### Option A: Go Install (Go 1.25+)
```bash
go install github.com/aloksinghal/shimproxy/cmd/mcp-shield@latest
```

### Option B: Prebuilt Release Binary
Download the matching archive (`darwin`/`linux`, `amd64`/`arm64`) from [GitHub Releases](https://github.com/aloksinghal/shimproxy/releases), verify `checksums.txt`, and move `mcp-shield` onto your `PATH` (e.g., `/usr/local/bin/mcp-shield`).

### Option C: Build From Source
```bash
git clone git@github.com:aloksinghal/shimproxy.git
cd shimproxy
go build -o bin/mcp-shield ./cmd/mcp-shield
```

---

## 2. Developer Laptop Rollout (5 Minutes)

### One-Command Auto-Wrap (`wrap` / `unwrap`)
`mcp-shield wrap` backs up each client config to `.bak` and rewrites both **local stdio** (`command` + `args`) and **remote HTTP** (`url` / `serverUrl` → `mcp-shield bridge`) entries to route through `mcp-shield`. It is idempotent—entries already wrapped are skipped.

```bash
# Auto-detect Antigravity, Claude Desktop, and Cursor configs
mcp-shield wrap -audit-log ~/.gemini/mcp-shield-audit.ndjson

# Or target a specific config file
mcp-shield wrap -file ~/.cursor/mcp.json -audit-log ~/.cursor/mcp-audit.ndjson

# Undo at any time (restores from .bak)
mcp-shield unwrap -file ~/.cursor/mcp.json
```

### Running a Local Server With Full Protections
```json
{
  "mcpServers": {
    "workspace-fs": {
      "command": "/usr/local/bin/mcp-shield",
      "args": [
        "-workspace", "/path/to/repo",
        "-gate-destructive",
        "-wrap-untrusted",
        "-audit-log", "/path/to/audit.ndjson",
        "-tag", "workspace-fs",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/repo"
      ]
    }
  }
}
```
What this enforces automatically:
- **Boundary confinement**: FD-pinned `os.OpenRoot` validation plus case-insensitive write-protection on `.git/hooks`, `.git/config`, `.vscode/`, `.mcp.json`, `.agents/`, and `.env*`.
- **Environment scrubbing**: Only the strict minimal allowlist (`PATH`, `HOME`, `TMPDIR`, `USER`, `LANG`, `LC_ALL`, `TERM`) is inherited unless `-inherit-env` specifies more.
- **Interactive destructive gating**: When `-gate-destructive` is set, destructive or unannotated tools prompt the client via `elicitation/create` when supported, and fail closed otherwise.
- **Untrusted-output wrapping**: Tool outputs are wrapped in random-nonce `[UNTRUSTED_MCP_OUTPUT ...]` envelopes to blunt indirect prompt injection.

### Connecting a Stdio Client to a Remote MCP Server (`bridge`)
Keep API tokens out of the agent's context and config files by referencing env var names:

```bash
export GITHUB_MCP_TOKEN="ghp_..."
export MY_API_KEY="..."
```

```json
{
  "mcpServers": {
    "github-remote": {
      "command": "/usr/local/bin/mcp-shield",
      "args": [
        "bridge",
        "-upstream", "https://api.githubcopilot.com/mcp",
        "-allow-hosts", "api.githubcopilot.com",
        "-auth-token-env", "GITHUB_MCP_TOKEN",
        "-header-env", "X-API-Key=MY_API_KEY",
        "-audit-log", "/path/to/audit.ndjson",
        "-tag", "github-remote"
      ]
    }
  }
}
```

### Containerized Servers (Automatic Hardening)
When the upstream command is `docker`, `podman`, or `nerdctl`, `mcp-shield` automatically injects `--network none` and strips `--privileged`, Docker/Podman socket mounts (`docker.sock`), `--cap-add`, `--pid=host`, unconfined `--security-opt`, and host bind mounts not listed in `-docker-allow-mounts`.

```bash
mcp-shield -docker-allow-mounts /path/to/repo -- \
  docker run --rm -i -v /path/to/repo:/workspace:ro ghcr.io/example/mcp-server:latest
```

---

## 3. Team & Production Deployment (Multi-Upstream Gateway)

Use `mcp-shield serve -config shimproxy.json` to run a single hardened Streamable HTTP gateway fronting multiple remote MCP servers behind inbound authentication, SSRF protection, and webhook alerting.

### Example `shimproxy.json`
```json
{
  "listen": "0.0.0.0:8080",
  "basePath": "/mcp",
  "inboundAuth": {
    "bearerTokenEnv": "GATEWAY_CLIENT_TOKEN",
    "apiKeyHeader": "X-Gateway-Key",
    "apiKeyEnv": "GATEWAY_API_KEY"
  },
  "audit": {
    "file": "/var/log/mcp-shield/audit.ndjson",
    "webhookUrl": "https://hooks.example.com/mcp-alerts",
    "webhookTokenEnv": "AUDIT_WEBHOOK_TOKEN",
    "onlyDenies": true
  },
  "defaults": {
    "maxSizeBytes": 4194304,
    "timeoutSeconds": 60,
    "wrapUntrusted": true,
    "gateDestructive": false,
    "allowInsecureHttp": false,
    "allowPrivateIps": false
  },
  "upstreams": {
    "github": {
      "url": "https://api.githubcopilot.com/mcp",
      "allowHosts": ["api.githubcopilot.com"],
      "authTokenEnv": "GITHUB_MCP_TOKEN"
    },
    "internal-crm": {
      "url": "https://crm-mcp.example.com/mcp",
      "allowHosts": ["*.example.com"],
      "authTokenFile": "/run/secrets/crm_mcp_token",
      "headerEnv": ["X-Tenant-ID=CRM_TENANT_ID"],
      "pinFile": "/etc/mcp-shield/pins/crm.pin.json",
      "pubkey": "/etc/mcp-shield/keys/shield.pub",
      "requireSignature": true
    }
  }
}
```

### Start the Gateway
```bash
export GATEWAY_CLIENT_TOKEN="$(openssl rand -hex 32)"
export GATEWAY_API_KEY="$(openssl rand -hex 32)"
export GITHUB_MCP_TOKEN="ghp_..."
export CRM_TENANT_ID="acme-prod"
export AUDIT_WEBHOOK_TOKEN="..."

mcp-shield serve -config /etc/mcp-shield/shimproxy.json
```

### Exposed Endpoints
| Endpoint | Auth Required | Purpose |
| :--- | :--- | :--- |
| `GET /healthz` | No | Liveness/readiness probe (`200 ok`) |
| `GET /servers` | Yes (when `inboundAuth` is set) | Lists configured upstream route names |
| `POST/GET/DELETE /mcp/<name>` | Yes (when `inboundAuth` is set) | Mediated Streamable HTTP endpoint (JSON & SSE) for upstream `<name>` |

> **Note:** Put a TLS-terminating reverse proxy (Caddy, nginx, Envoy, or cloud ALB/Ingress) in front of `mcp-shield serve` when exposing it outside `127.0.0.1` or a private VPC.

### Minimal Dockerfile
```dockerfile
FROM golang:1.25 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/mcp-shield ./cmd/mcp-shield

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mcp-shield /mcp-shield
ENTRYPOINT ["/mcp-shield"]
CMD ["serve", "-config", "/etc/mcp-shield/shimproxy.json"]
```

---

## 4. Supply-Chain Pinning (Anti-Rug-Pull)

Generate an Ed25519 keypair once (keep `shield.priv` offline / in CI secrets; distribute `shield.pub` to dev machines and gateways):

```bash
mcp-shield keygen -out-priv shield.priv -out-pub shield.pub
```

Pin a vetted MCP server binary and its `tools/list` definitions:

```bash
mcp-shield pin -name fs-server -privkey shield.priv -out fs-server.pin.json -- \
  npx -y @modelcontextprotocol/server-filesystem /path/to/repo
```

Enforce the signed pin at runtime:

```bash
mcp-shield \
  -workspace /path/to/repo \
  -pin-file fs-server.pin.json \
  -pubkey shield.pub \
  -require-signature \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/repo
```

Any silent change to the binary, tool description, `inputSchema`, or `annotations` fails closed immediately and logs `"decision":"deny"`.

---

## 5. Monitoring & Incident Response

### Local NDJSON Audit Log
```bash
# Stream all intercepted calls
tail -f /var/log/mcp-shield/audit.ndjson

# Show only blocked attempts (boundary violations, rug pulls, destructive denials)
grep '"decision":"deny"' /var/log/mcp-shield/audit.ndjson
```

### Real-Time Webhook Alerts
Set `audit.webhookUrl` (and `"onlyDenies": true` to avoid noise) in `shimproxy.json`, or pass:
```bash
mcp-shield serve ... \
  -audit-webhook https://hooks.example.com/mcp-alerts \
  -audit-webhook-token-env AUDIT_WEBHOOK_TOKEN \
  -audit-only-denies
```

Webhook delivery uses a bounded non-blocking queue so a slow or unreachable collector never stalls live agent traffic.

---

## 6. Local Sandbox Mode (`jail`, macOS)

To run an arbitrary script or CLI tool inside a macOS kernel Seatbelt sandbox that permits read/write only inside the workspace while blocking `~/Desktop`, `~/Downloads`, `~/Documents`, `~/.ssh`, `~/.aws`, and `~/.gnupg`:

```bash
mcp-shield jail --workspace /path/to/repo -- python3 untrusted_script.py
```

On Linux, subprocess `MemoryLimitBytes` is enforced via `prlimit64` (`RLIMIT_AS`), and container `run`/`create` invocations enforce `--read-only`, `--memory`, and `--cpu-shares` when configured.

---

## 7. Security Best Practices Checklist

1. **Always terminate TLS** in front of `mcp-shield serve` when binding beyond `127.0.0.1`.
2. **Never pass raw secrets in CLI args or `mcp_config.json`**: always use `-auth-token-env`, `-auth-token-file`, or `-header-env`.
3. **Keep `-allow-insecure-http` and `-allow-private-ips` off** in production so SSRF and metadata (`169.254.169.254`) protection stays active.
4. **Always specify `-allow-hosts`** for every remote upstream.
5. **Pin production MCP servers** with `-pin-file`, `-pubkey`, and `-require-signature` so silent upstream updates fail closed.
6. **Stream denies to a central collector** (`onlyDenies: true`) and alert on repeated `.git/hooks`, boundary, or rug-pull denials.
