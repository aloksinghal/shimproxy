package sandbox

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestSanitizeDockerArgs_DefaultsAndDangerousFlags(t *testing.T) {
	args := []string{
		"run",
		"--rm",
		"-i",
		"--privileged",
		"--network", "host",
		"-p", "8080:80",
		"-v", "/var/run/docker.sock:/var/run/docker.sock",
		"--volume=/Users/alok/.ssh:/root/.ssh",
		"--mount", "type=bind,source=/etc/shadow,target=/shadow",
		"--cap-add", "SYS_ADMIN",
		"--pid=host",
		"--security-opt", "seccomp=unconfined",
		"-e", "LOG_LEVEL=info",
		"ghcr.io/example/mcp-server:latest",
		"--server-flag", "-v", // inner container arg must not be stripped
	}

	sanitized, stripped, err := SanitizeDockerArgs(args, DockerPolicy{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	joined := strings.Join(sanitized, " ")

	if !strings.Contains(joined, "run --network none") {
		t.Errorf("expected --network none injected after run, got: %q", joined)
	}

	for _, forbidden := range []string{
		"--privileged",
		"host",
		"8080:80",
		"docker.sock",
		".ssh",
		"/etc/shadow",
		"SYS_ADMIN",
		"--pid=host",
		"unconfined",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("expected dangerous token %q to be stripped, got: %q", forbidden, joined)
		}
	}

	// Safe flags and inner container arguments must remain intact
	if !slices.Contains(sanitized, "-e") || !slices.Contains(sanitized, "LOG_LEVEL=info") {
		t.Errorf("expected safe env flag preserved, got: %v", sanitized)
	}
	if !slices.Contains(sanitized, "--server-flag") || sanitized[len(sanitized)-1] != "-v" {
		t.Errorf("expected inner container args preserved, got: %v", sanitized)
	}

	if len(stripped) < 7 {
		t.Errorf("expected stripped flags recorded, got: %v", stripped)
	}
}

func TestSanitizeDockerArgs_AllowedMountsAndSocketGuard(t *testing.T) {
	allowedWS := t.TempDir()

	args := []string{
		"run",
		"-v", allowedWS + ":/workspace:ro",
		"-v", "/var/run/docker.sock:/var/run/docker.sock",
		"-v", "/tmp/evil:/evil",
		"my-image",
	}

	sanitized, stripped, err := SanitizeDockerArgs(args, DockerPolicy{
		AllowedMounts: []string{allowedWS},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	joined := strings.Join(sanitized, " ")
	if !strings.Contains(joined, allowedWS+":/workspace:ro") {
		t.Errorf("expected authorized workspace mount preserved, got: %q", joined)
	}
	if strings.Contains(joined, "docker.sock") || strings.Contains(joined, "/tmp/evil") {
		t.Errorf("expected unauthorized mounts stripped, got: %q", joined)
	}
	if len(stripped) != 2 {
		t.Errorf("expected 2 stripped mounts, got %v", stripped)
	}
}

func TestSanitizeDockerArgs_StrictReject(t *testing.T) {
	_, _, err := SanitizeDockerArgs([]string{"run", "--privileged", "alpine"}, DockerPolicy{
		StrictReject: true,
	})
	if !errors.Is(err, ErrDangerousDockerFlag) {
		t.Errorf("expected ErrDangerousDockerFlag, got: %v", err)
	}
}

func TestSanitizeDockerArgs_InjectsResourceLimits(t *testing.T) {
	sanitized, _, err := SanitizeDockerArgs([]string{"run", "--rm", "alpine"}, DockerPolicy{
		ReadOnlyRootfs:   true,
		MemoryLimitBytes: 256 * 1024 * 1024,
		CPUShares:        512,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	joined := strings.Join(sanitized, " ")
	for _, want := range []string{"--network none", "--read-only", "--memory 268435456", "--cpu-shares 512"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected %q in sanitized args, got: %q", want, joined)
		}
	}
}
