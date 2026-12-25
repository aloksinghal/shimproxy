# shimproxy (`mcp-shield`)

[![CI](https://github.com/aloksinghal/shimproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/aloksinghal/shimproxy/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/aloksinghal/shimproxy.svg)](https://pkg.go.dev/github.com/aloksinghal/shimproxy)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Security and isolation proxy for **remote** (Streamable HTTP) and local (stdio) Model Context Protocol (MCP) servers written in Go.

`mcp-shield` sits between an MCP client (such as Antigravity, Cursor, or Claude Desktop) and upstream MCP servers, enforcing SSRF protection & host allowlisting, outbound credential injection (never leaked to the agent), strict transport bounds, OS-pinned workspace confinement, cryptographic tool pinning, fail-closed destructive gating, untrusted-output wrapping, and structured NDJSON audit logging.

---

## Security Architecture

| Layer | Package | Protections |
| :--- | :--- | :--- |
| **Remote Proxy & SSRF Guard** | `pkg/remote` | Streamable HTTP reverse proxy (`serve`) and stdio-to-remote bridge (`bridge`) supporting JSON and SSE (`text/event-stream`). Enforces `https://`, host allowlists (`*.example.com`), dial-time IP validation (blocks loopback, RFC1918, `169.254.169.254` metadata, IPv6 link-local, CGNAT, and DNS rebinding), redirect re-validation, and outbound Bearer/custom header injection from env/files. |
| **Transport Boundary** | `pkg/transport` | Bounded JSON-RPC stdio framing (`-max-size`, default 4 MB), strict `utf8.Valid` validation before unmarshaling, early `-32700 Parse error` recovery without crashing, mutex-protected writes. |
| **Workspace Confinement** | `pkg/boundary` | FD-pinned `os.OpenRoot` validation eliminating APFS symlink TOCTOU races and path-alias escapes; recursive inspection of nested tool arguments and `file://` URIs; case-insensitive write-protection for `.git/hooks`, `.git/config`, `.vscode/`, `.mcp.json`, `.agents/`, and `.env*`. |
| **Subprocess & Container Isolation** | `pkg/sandbox` | Process-group isolation (`Setpgid: true`) with `SIGTERM` → `SIGKILL` escalation; strict `cmd.Env` allowlist scrubbing host secrets/OAuth tokens by default; automatic Docker/Podman/nerdctl sanitization enforcing `--network none` and stripping `--privileged`, socket mounts (`docker.sock`), `--cap-add`, `--pid=host`, and unauthorized host binds. |
| **Supply-Chain Integrity** | `pkg/integrity` | Crypto-agile Ed25519 + SHA-256 pinning (`ServerPin` manifests) for server binaries and canonical `tools/list` definitions to fail closed on silent upstream updates ("rug pulls"); runtime-sealed `ImmutableToolRegistry`. |
| **Protocol Hygiene & Auditing** | `pkg/policy`, `pkg/audit`, `pkg/proxy` | Fail-closed destructive tool gating honoring `readOnlyHint`/`destructiveHint` when client elicitation is unavailable; random-nonce `[UNTRUSTED_MCP_OUTPUT ...]` wrapping with delimiter escaping to blunt indirect prompt injection; thread-safe NDJSON audit logs. |

---

## Installation & Build

Requires **Go 1.25+** (for `os.OpenRoot` support).

```bash
# Install directly via Go
go install github.com/aloksinghal/shimproxy/cmd/mcp-shield@latest

# Or clone and build locally
git clone git@github.com:aloksinghal/shimproxy.git
cd shimproxy
go build -o bin/mcp-shield ./cmd/mcp-shield
```

---

## Quick Start

For full developer-laptop and production deployment instructions, see **[GUIDE.md](GUIDE.md)**.

### 1. Remote MCP Reverse Proxy (`serve`)

Expose a hardened local Streamable HTTP endpoint (`http://127.0.0.1:8080/mcp`) fronting a remote MCP server with SSRF protection, host allowlisting, and outbound Bearer token injection:

```bash
export REMOTE_MCP_TOKEN="your-secret-token"

./bin/mcp-shield serve \
  -listen 127.0.0.1:8080 \
  -upstream https://mcp.example.com/mcp \
  -allow-hosts mcp.example.com \
  -auth-token-env REMOTE_MCP_TOKEN \
  -audit-log ./mcp-shield-audit.ndjson
```

### 2. Stdio-to-Remote Bridge (`bridge`)

Connect stdio-only MCP clients (like Antigravity or Claude Desktop) to a remote Streamable HTTP MCP server without exposing API tokens to the agent:

```json
{
  "mcpServers": {
    "remote-api": {
      "command": "/path/to/bin/mcp-shield",
      "args": [
        "bridge",
        "-upstream", "https://mcp.example.com/mcp",
        "-allow-hosts", "mcp.example.com",
        "-auth-token-env", "REMOTE_MCP_TOKEN",
        "-header-env", "X-API-Key=REMOTE_API_KEY",
        "-audit-log", "/path/to/mcp-shield-audit.ndjson"
      ]
    }
  }
}
```

### 3. Wrap a Local Stdio MCP Server in `mcp_config.json`

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/path/to/bin/mcp-shield",
      "args": [
        "-workspace", "/path/to/your/workspace",
        "-audit-log", "/path/to/mcp-shield-audit.ndjson",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/your/workspace"
      ]
    }
  }
}
```

### 2. Generate Ed25519 Keys & Pin a Vetted Server (Anti-Rug-Pull)

```bash
# Generate an Ed25519 signing keypair
./bin/mcp-shield keygen -out-priv shield.priv -out-pub shield.pub

# Handshake with the vetted server, hash its binary & tools/list, and sign the manifest
./bin/mcp-shield pin -name fs-server -privkey shield.priv -out fs-server.pin.json -- \
  npx -y @modelcontextprotocol/server-filesystem /path/to/your/workspace

# Run with strict cryptographic verification
./bin/mcp-shield \
  -workspace /path/to/your/workspace \
  -pin-file fs-server.pin.json \
  -pubkey shield.pub \
  -require-signature \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/your/workspace
```

### 3. macOS Kernel Seatbelt Jail (`jail`)

Run an arbitrary command or shell confined to a workspace directory at the macOS kernel level (blocking `~/Desktop`, `~/Downloads`, `~/Documents`, `~/.ssh`, `~/.aws`, `~/.gnupg` by default):

```bash
./bin/mcp-shield jail --workspace /path/to/your/workspace -- python3 script.py
```

---

## CLI Reference

```text
Usage: mcp-shield serve [flags] (Streamable HTTP reverse proxy for remote MCP servers)
       mcp-shield bridge [flags] (stdio-to-remote Streamable HTTP bridge)
       mcp-shield [flags] -- <upstream-command> [args...] (local stdio proxy)
       mcp-shield pin [flags] -- <upstream-command> [args...]
       mcp-shield keygen [flags]
       mcp-shield jail [flags] -- <command> [args...]
```

Key flags for `serve` / `bridge`:
- `-upstream` — Target remote Streamable HTTP MCP URL (`https://...` required by default).
- `-listen` / `-path` — Local bind address (default `127.0.0.1:8080`) and endpoint path (default `/mcp`) for `serve`.
- `-allow-hosts` — Comma-separated upstream host allowlist (exact or `*.example.com`).
- `-auth-token-env` / `-auth-token-file` — Inject outbound `Authorization: Bearer ...` without exposing it to the client.
- `-header-env` — Comma-separated `Header=ENV_VAR` pairs injected on outbound requests.
- `-allow-insecure-http` / `-allow-private-ips` — Opt-in overrides for local development/testing only.

Key flags for `mcp-shield`:
- `-workspace` — Comma-separated workspace root(s) for `os.OpenRoot` confinement and `.git/hooks` write-protection.
- `-audit-log` — Path to structured NDJSON audit log file (`timestamp`, `tool`, `target`, `decision`, `reason`).
- `-pin-file` / `-pubkey` / `-require-signature` / `-binary-sha256` — Cryptographic supply-chain verification flags.
- `-gate-destructive` — Fail closed on destructive or unannotated tools when the MCP client lacks `elicitation` support.
- `-wrap-untrusted` — Wrap tool outputs in nonce-tagged `[UNTRUSTED_MCP_OUTPUT ...]` envelopes (default `true`).
- `-clear-env` / `-inherit-env` — Strict subprocess environment allowlist controls.
- `-docker-allow-network` / `-docker-allow-mounts` — Overrides for containerized MCP server sanitization (`--network none` enforced by default).
- `-max-size` — Maximum JSON-RPC message size in bytes (default `4194304`).

---

## Running Tests & Fuzzing

```bash
# Run unit, integration, and adversarial regression tests with race detection
go test -count=1 -v -race ./...

# Run the JSON-RPC ingress fuzz target
go test -fuzz=FuzzInspectClientMessage -fuzztime=30s ./pkg/proxy
```

---

## Current Scope & Limitations (`v0.1.0`)

- **Remote & local transports**: Supports Streamable HTTP (`serve` / `bridge`, JSON and SSE) and local `stdio` proxying.
- **No inbound proxy auth yet**: `serve` binds to `127.0.0.1:8080` by default; inbound client Bearer/API-key auth is not yet implemented.
- **macOS Seatbelt `jail`**: `mcp-shield jail` uses macOS `sandbox-exec`; Linux/Windows fall back to stubbed `ApplySeatbelt` errors.
- **Destructive gating (`-gate-destructive`)**: Fails closed on destructive or unannotated tools whenever the MCP client lacks `elicitation` support; live `elicitation/create` prompt forwarding in `cmd/mcp-shield` is not yet wired.
- **Container resource limits**: `MemoryLimitBytes`, `CPUShares`, and `ReadOnlyRootfs` fields on `sandbox.Config` are reserved for future Linux cgroup/container driver integration.

---

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities privately.

## License

[MIT](LICENSE)
