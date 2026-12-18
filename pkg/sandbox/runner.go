package sandbox

import (
	"context"
	"io"
	"time"

	"github.com/mcp-shield/mcp-shield/pkg/transport"
)

// DefaultAllowedEnvVars is the strict minimal environment allowlist passed to
// spawned MCP servers when no explicit InheritEnv list is provided and ClearEnv is false.
// Credentials, API keys, OAuth tokens, and arbitrary host variables are never inherited.
var DefaultAllowedEnvVars = []string{
	"PATH",
	"HOME",
	"TMPDIR",
	"USER",
	"LANG",
	"LC_ALL",
	"TERM",
}

// Process represents a spawned sandboxed process with controlled I/O and lifecycle.
type Process interface {
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	Wait() error
	Kill() error
	Pid() int
}

// Config defines the execution sandbox boundaries.
type Config struct {
	// Command execution specification
	Path string
	Args []string
	Dir  string

	// Environment isolation
	Env        []string // Explicit KEY=VALUE environment variables to set
	InheritEnv []string // Strict allowlist of host env var names permitted to pass through
	ClearEnv   bool     // If true, inherit nothing from host unless explicitly listed in InheritEnv

	// Container sanitization policy (automatically applied for docker/podman/nerdctl)
	Docker                    DockerPolicy
	DisableDockerSanitization bool

	// Lifecycle management
	GracePeriod time.Duration // Time to wait after SIGTERM before escalating to SIGKILL (default: 3s)

	// Resource boundaries & container specifications (cgroups / container drivers)
	MemoryLimitBytes int64
	CPUShares        int64
	ReadOnlyRootfs   bool
}

// Runner defines the contract for executing sandboxed processes.
type Runner interface {
	Start(ctx context.Context, cfg Config) (Process, error)
}

// NewTransport bridges a sandboxed process's standard I/O streams with StdioTransport.
func NewTransport(proc Process, maxSize int64) *transport.StdioTransport {
	return transport.NewStdioTransport(proc.Stdout(), proc.Stdin(), maxSize)
}
