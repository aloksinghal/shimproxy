//go:build unix || darwin || linux

package sandbox

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestUnixRunner_ExecutionAndPiping(t *testing.T) {
	runner := NewRunner()
	ctx := context.Background()

	proc, err := runner.Start(ctx, Config{
		Path: "/bin/sh",
		Args: []string{"-c", "echo 'hello from sandbox'"},
	})
	if err != nil {
		t.Fatalf("failed to start process: %v", err)
	}

	out, err := io.ReadAll(proc.Stdout())
	if err != nil {
		t.Fatalf("failed reading stdout: %v", err)
	}

	if err := proc.Wait(); err != nil {
		t.Fatalf("process exited with error: %v", err)
	}

	if !strings.Contains(string(out), "hello from sandbox") {
		t.Errorf("expected stdout to contain 'hello from sandbox', got: %s", string(out))
	}
}

func TestUnixRunner_StdioBridge(t *testing.T) {
	runner := NewRunner()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Launch cat which echoes stdin to stdout
	proc, err := runner.Start(ctx, Config{
		Path: "/bin/cat",
	})
	if err != nil {
		t.Fatalf("failed to start process: %v", err)
	}
	defer proc.Kill()

	// Bridge with StdioTransport
	transport := NewTransport(proc, 1024)

	testMsg := []byte(`{"jsonrpc":"2.0","method":"echo","id":1}`)
	if err := transport.WriteMessage(ctx, testMsg); err != nil {
		t.Fatalf("failed to write message: %v", err)
	}

	received, err := transport.ReadMessage(ctx)
	if err != nil {
		t.Fatalf("failed to read message: %v", err)
	}

	if string(received) != string(testMsg) {
		t.Errorf("got %q, expected %q", string(received), string(testMsg))
	}
}

func TestUnixRunner_EnvironmentIsolation(t *testing.T) {
	runner := NewRunner()
	ctx := context.Background()

	t.Setenv("SECRET_HOST_VAR", "leaked_secret_token")

	// Ensure uninherited variables are stripped when ClearEnv is true
	proc, err := runner.Start(ctx, Config{
		Path:     "/bin/sh",
		Args:     []string{"-c", "echo SECURE_PARAM=$SECURE_PARAM; echo SENSITIVE=$SECRET_HOST_VAR"},
		ClearEnv: true,
		Env:      []string{"SECURE_PARAM=isolated_value"},
	})
	if err != nil {
		t.Fatalf("failed to start process: %v", err)
	}

	out, err := io.ReadAll(proc.Stdout())
	if err != nil {
		t.Fatalf("failed reading stdout: %v", err)
	}

	if err := proc.Wait(); err != nil {
		t.Fatalf("process wait failed: %v", err)
	}

	outStr := string(out)
	if !strings.Contains(outStr, "SECURE_PARAM=isolated_value") {
		t.Errorf("expected explicit env var, got: %s", outStr)
	}
	if strings.Contains(outStr, "leaked_secret_token") {
		t.Errorf("sensitive host variable was not stripped: %s", outStr)
	}
}

func TestUnixRunner_StrictDefaultEnvAllowlist(t *testing.T) {
	runner := NewRunner()
	ctx := context.Background()

	// Populate host env with credentials that do NOT contain KEY/SECRET/TOKEN
	// (testing strict allowlist rather than naive substring blocklist).
	t.Setenv("GITHUB_PAT", "ghp_secret_pat")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/Users/alok/.config/gcloud/adc.json")
	t.Setenv("ANTIGRAVITY_OAUTH_CREDS", "oauth_refresh_xyz")
	t.Setenv("OPENAI_API_KEY", "sk-test-123")

	// Even with ClearEnv=false and InheritEnv=nil, only DefaultAllowedEnvVars pass.
	proc, err := runner.Start(ctx, Config{
		Path: "/bin/sh",
		Args: []string{"-c", "env"},
	})
	if err != nil {
		t.Fatalf("failed to start process: %v", err)
	}

	out, err := io.ReadAll(proc.Stdout())
	if err != nil {
		t.Fatalf("failed reading stdout: %v", err)
	}
	if err := proc.Wait(); err != nil {
		t.Fatalf("process wait failed: %v", err)
	}

	outStr := string(out)
	for _, leaked := range []string{
		"GITHUB_PAT",
		"ghp_secret_pat",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"ANTIGRAVITY_OAUTH_CREDS",
		"OPENAI_API_KEY",
	} {
		if strings.Contains(outStr, leaked) {
			t.Errorf("credential %q leaked into child environment: %s", leaked, outStr)
		}
	}
}

func TestUnixRunner_ContextCancellation(t *testing.T) {
	runner := NewRunner()
	ctx, cancel := context.WithCancel(context.Background())

	// Start long-running process
	proc, err := runner.Start(ctx, Config{
		Path:        "/bin/sleep",
		Args:        []string{"30"},
		GracePeriod: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to start sleep process: %v", err)
	}

	// Cancel context after small delay
	time.Sleep(50 * time.Millisecond)
	cancel()

	waitErr := proc.Wait()
	if waitErr == nil {
		t.Errorf("expected error on cancelled process, got nil")
	}
}
