//go:build linux

package sandbox

import (
	"fmt"
	"syscall"
	"unsafe"
)

// applyProcessLimits enforces MemoryLimitBytes via Linux prlimit64 (RLIMIT_AS).
func applyProcessLimits(pid int, cfg Config) error {
	if cfg.MemoryLimitBytes <= 0 {
		return nil
	}
	limit := syscall.Rlimit{
		Cur: uint64(cfg.MemoryLimitBytes),
		Max: uint64(cfg.MemoryLimitBytes),
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PRLIMIT64,
		uintptr(pid),
		uintptr(syscall.RLIMIT_AS),
		uintptr(unsafe.Pointer(&limit)),
		0, 0, 0,
	)
	if errno != 0 {
		return fmt.Errorf("prlimit64 RLIMIT_AS failed for pid %d: %w", pid, errno)
	}
	return nil
}
