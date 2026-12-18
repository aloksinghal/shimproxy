//go:build darwin && cgo

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeatbeltSandbox_KernelDenial(t *testing.T) {
	if os.Getenv("GO_WANT_SEATBELT_HELPER") == "1" {
		runSeatbeltHelper()
		return
	}

	tempDir := t.TempDir()
	allowedDir := filepath.Join(tempDir, "allowed")
	deniedDir := filepath.Join(tempDir, "denied")

	_ = os.MkdirAll(allowedDir, 0755)
	_ = os.MkdirAll(deniedDir, 0755)

	_ = os.WriteFile(filepath.Join(allowedDir, "file.txt"), []byte("ok"), 0644)
	_ = os.WriteFile(filepath.Join(deniedDir, "secret.txt"), []byte("secret"), 0644)

	// Launch subprocess helper to test seatbelt confinement
	cmd := exec.Command(os.Args[0], "-test.run=TestSeatbeltSandbox_KernelDenial")
	cmd.Env = append(os.Environ(),
		"GO_WANT_SEATBELT_HELPER=1",
		"TEST_ALLOWED_DIR="+allowedDir,
		"TEST_DENIED_DIR="+deniedDir,
	)

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("seatbelt helper process failed with error: %v\nOutput: %s", err, string(out))
	}

	outStr := string(out)
	if !strings.Contains(outStr, "DENIED_ACCESS_CONFIRMED") {
		t.Errorf("expected kernel denial confirmation, got: %s", outStr)
	}
	if !strings.Contains(outStr, "ALLOWED_ACCESS_CONFIRMED") {
		t.Errorf("expected permitted access confirmation, got: %s", outStr)
	}
}

func runSeatbeltHelper() {
	allowedDir := os.Getenv("TEST_ALLOWED_DIR")
	deniedDir := os.Getenv("TEST_DENIED_DIR")

	profile := GenerateProfile(ProfileOptions{
		WorkspaceDir: allowedDir,
		DeniedPaths:  []string{deniedDir},
	})

	if err := ApplySeatbelt(profile); err != nil {
		os.Stderr.WriteString("ApplySeatbelt error: " + err.Error() + "\n")
		os.Exit(1)
	}

	// 1. Verify reading from allowed directory works
	allowedFile := filepath.Join(allowedDir, "file.txt")
	if data, err := os.ReadFile(allowedFile); err != nil || string(data) != "ok" {
		os.Stderr.WriteString("Failed reading allowed file: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Stdout.WriteString("ALLOWED_ACCESS_CONFIRMED\n")

	// 2. Verify reading from denied directory is blocked by kernel
	deniedFile := filepath.Join(deniedDir, "secret.txt")
	_, err := os.ReadFile(deniedFile)
	if err == nil {
		os.Stderr.WriteString("SECURITY VIOLATION: Denied file was read successfully!\n")
		os.Exit(2)
	}

	os.Stdout.WriteString("DENIED_ACCESS_CONFIRMED: " + err.Error() + "\n")
	os.Exit(0)
}
