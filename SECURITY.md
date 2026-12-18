# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v0.1.x` / `main` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `shimproxy` (`mcp-shield`)—such as a workspace boundary bypass, symlink TOCTOU issue, Docker flag sanitization bypass, environment variable leak, or cryptographic pinning flaw—please **do not open a public GitHub issue**.

Instead, report it privately using **GitHub Private Vulnerability Reporting**:
- https://github.com/aloksinghal/shimproxy/security/advisories/new

Please include:
1. A clear description of the vulnerability and affected package (`pkg/boundary`, `pkg/sandbox`, `pkg/integrity`, `pkg/policy`, `pkg/proxy`, `pkg/transport`, or `cmd/mcp-shield`).
2. Minimal reproduction steps or a failing Go test case.
3. Any suggested mitigation or patch.

We aim to acknowledge reports within 48 hours and coordinate a fix and release advisory promptly.
