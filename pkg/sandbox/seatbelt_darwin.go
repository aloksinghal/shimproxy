//go:build darwin && cgo

package sandbox

/*
#cgo LDFLAGS: -lSystem
#include <sandbox.h>
#include <stdlib.h>

static int apply_profile(const char* profile, char** err_out) {
    char* errbuf = NULL;
    int rc = sandbox_init(profile, 0, &errbuf);
    if (rc != 0 && errbuf != NULL) {
        *err_out = errbuf;
    }
    return rc;
}
*/
import "C"
import (
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"
)

// ProfileOptions defines parameters for generating a Seatbelt profile.
type ProfileOptions struct {
	WorkspaceDir string
	DeniedPaths  []string
}

// GenerateProfile constructs a macOS Seatbelt Scheme policy.
func GenerateProfile(opts ProfileOptions) string {
	var sb strings.Builder
	sb.WriteString(`(version 1)
(deny default)

;; Standard execution and system dependencies
(allow process-exec*)
(allow process-fork)
(allow process-info*)
(allow sysctl*)
(allow mach-lookup)
(allow ipc-posix*)

(allow file-read*
    (subpath "/usr")
    (subpath "/System")
    (subpath "/Library")
    (subpath "/opt/homebrew")
    (subpath "/bin")
    (subpath "/sbin")
    (subpath "/private/var")
    (subpath "/var")
    (subpath "/private/tmp")
    (subpath "/tmp")
    (subpath "/dev"))

(allow file-write*
    (subpath "/private/var")
    (subpath "/var")
    (subpath "/private/tmp")
    (subpath "/tmp")
    (subpath "/dev/null")
    (subpath "/dev/zero"))

;; Local IPC loopback
(allow network* (local ip "*:*"))
`)

	// 1. First write broad denials (e.g. /Users/alok/Desktop)
	for _, denied := range opts.DeniedPaths {
		if denied != "" {
			res, err := filepath.EvalSymlinks(denied)
			if err == nil && res != denied {
				sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (subpath %q))\n", res))
			}
			sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (subpath %q))\n", denied))
		}
	}

	// 2. Then write explicit workspace exceptions (e.g. /Users/alok/Desktop/Shimproxy)
	if opts.WorkspaceDir != "" {
		res, err := filepath.EvalSymlinks(opts.WorkspaceDir)
		if err == nil && res != opts.WorkspaceDir {
			sb.WriteString(fmt.Sprintf("\n(allow file-read* file-write* (subpath %q))\n", res))
		}
		sb.WriteString(fmt.Sprintf("(allow file-read* file-write* (subpath %q))\n", opts.WorkspaceDir))
	}

	return sb.String()
}

// ApplySeatbelt locks the current process into an irrevocable kernel sandbox.
// All child processes spawned via fork/exec will inherit these exact restrictions.
func ApplySeatbelt(profile string) error {
	cProfile := C.CString(profile)
	defer C.free(unsafe.Pointer(cProfile))

	var cErr *C.char
	rc := C.apply_profile(cProfile, &cErr)
	if rc != 0 {
		var errMsg string
		if cErr != nil {
			errMsg = C.GoString(cErr)
			C.sandbox_free_error(cErr)
		} else {
			errMsg = "unknown sandbox_init error"
		}
		return fmt.Errorf("kernel sandbox_init failed (code %d): %s", rc, errMsg)
	}

	return nil
}
