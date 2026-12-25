//go:build unix || darwin || linux

package sandbox

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultGracePeriod = 3 * time.Second
)

// UnixRunner launches processes with process-group isolation, strict environment
// allowlisting, Docker flag sanitization, and signal propagation.
type UnixRunner struct{}

func NewRunner() Runner {
	return &UnixRunner{}
}

type unixProcess struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	stderr   io.ReadCloser
	done     chan struct{}
	once     sync.Once
	waitErr  error
	waitOnce sync.Once
}

func (p *unixProcess) Stdin() io.WriteCloser { return p.stdin }
func (p *unixProcess) Stdout() io.ReadCloser { return p.stdout }
func (p *unixProcess) Stderr() io.ReadCloser { return p.stderr }
func (p *unixProcess) Pid() int              { return p.cmd.Process.Pid }

func (p *unixProcess) Wait() error {
	p.waitOnce.Do(func() {
		p.waitErr = p.cmd.Wait()
		p.once.Do(func() { close(p.done) })
	})
	return p.waitErr
}

func (p *unixProcess) Kill() error {
	p.once.Do(func() { close(p.done) })
	if p.cmd.Process == nil {
		return nil
	}
	// Kill entire process group
	return syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
}

func (r *UnixRunner) Start(ctx context.Context, cfg Config) (Process, error) {
	if cfg.Path == "" {
		return nil, fmt.Errorf("process path cannot be empty")
	}

	args := cfg.Args
	if IsContainerCommand(cfg.Path) && !cfg.DisableDockerSanitization {
		dockerPolicy := cfg.Docker
		if dockerPolicy.MemoryLimitBytes == 0 {
			dockerPolicy.MemoryLimitBytes = cfg.MemoryLimitBytes
		}
		if dockerPolicy.CPUShares == 0 {
			dockerPolicy.CPUShares = cfg.CPUShares
		}
		if !dockerPolicy.ReadOnlyRootfs {
			dockerPolicy.ReadOnlyRootfs = cfg.ReadOnlyRootfs
		}
		sanitized, _, err := SanitizeDockerArgs(args, dockerPolicy)
		if err != nil {
			return nil, fmt.Errorf("docker flag sanitization failed: %w", err)
		}
		args = sanitized
	}

	cmd := exec.Command(cfg.Path, args...)
	cmd.Dir = cfg.Dir
	cmd.Env = buildIsolatedEnv(cfg)

	// Isolate in dedicated process group so signals propagate to all children
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open stdin pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open stdout pipe: %w", err)
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start process: %w", err)
	}

	if err := applyProcessLimits(cmd.Process.Pid, cfg); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return nil, fmt.Errorf("failed to apply resource limits: %w", err)
	}

	proc := &unixProcess{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		done:   make(chan struct{}),
	}

	gracePeriod := cfg.GracePeriod
	if gracePeriod <= 0 {
		gracePeriod = DefaultGracePeriod
	}

	// Signal and lifetime monitor
	go func() {
		select {
		case <-ctx.Done():
			// Context canceled: send SIGTERM to process group
			pgid := cmd.Process.Pid
			_ = syscall.Kill(-pgid, syscall.SIGTERM)

			select {
			case <-proc.done:
				// Process exited cleanly after SIGTERM
				return
			case <-time.After(gracePeriod):
				// Grace period expired, escalate to SIGKILL
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
		case <-proc.done:
			return
		}
	}()

	return proc, nil
}

// buildIsolatedEnv enforces a strict allowlist over host environment variables.
// It always returns a non-nil slice so os/exec never falls back to inheriting
// the full parent environment.
func buildIsolatedEnv(cfg Config) []string {
	env := make([]string, 0, len(cfg.InheritEnv)+len(cfg.Env))

	var allowlist []string
	if cfg.ClearEnv {
		allowlist = cfg.InheritEnv
	} else if len(cfg.InheritEnv) > 0 {
		allowlist = cfg.InheritEnv
	} else {
		allowlist = DefaultAllowedEnvVars
	}

	seen := make(map[string]bool, len(allowlist))
	for _, key := range allowlist {
		k := strings.TrimSpace(key)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if val, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+val)
		}
	}

	// Apply explicit variables from configuration
	env = append(env, cfg.Env...)
	return env
}
