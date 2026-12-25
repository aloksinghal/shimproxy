//go:build !linux

package sandbox

// applyProcessLimits is a no-op on non-Linux Unix platforms where RLIMIT_AS
// is incompatible with modern runtime virtual memory reservations.
// Container resource limits (--memory, --cpu-shares, --read-only) are enforced
// via DockerPolicy across all platforms.
func applyProcessLimits(_ int, _ Config) error {
	return nil
}
