package boundary

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func setupTestWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()

	for _, dir := range []string{
		".git/hooks",
		".git/modules/sub/hooks",
		".vscode",
		".agents/rules",
		"src",
	} {
		if err := os.MkdirAll(filepath.Join(ws, dir), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	files := map[string]string{
		".git/config":               "[core]\n\trepositoryformatversion = 0\n",
		".git/hooks/pre-commit":     "#!/bin/sh\nexit 0\n",
		".vscode/tasks.json":        "{}",
		".mcp.json":                 "{}",
		".agents/settings.json":     "{}",
		".agents/rules/mcp_only.md": "# rule",
		"src/main.go":               "package main\n",
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(ws, rel), []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	return ws
}

func TestWorkspaceBoundary_AllowedReadAndWrite(t *testing.T) {
	ws := setupTestWorkspace(t)
	b, err := NewWorkspaceBoundary([]string{ws})
	if err != nil {
		t.Fatalf("NewWorkspaceBoundary: %v", err)
	}
	defer b.Close()

	// Valid read via FD-pinned os.Root
	data, err := b.ReadFile(filepath.Join(ws, "src/main.go"))
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(data) != "package main\n" {
		t.Errorf("unexpected file content: %q", string(data))
	}

	// Valid relative write
	if err := b.WriteFile("src/helper.go", []byte("package main\n// ok\n"), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	got, err := b.ReadFile("src/helper.go")
	if err != nil || string(got) != "package main\n// ok\n" {
		t.Fatalf("unexpected written content: %q, err=%v", string(got), err)
	}
}

func TestWorkspaceBoundary_BlocksEscapeAndSymlinkTOCTOU(t *testing.T) {
	ws := setupTestWorkspace(t)
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	// Create symlinks inside workspace pointing outside
	if err := os.Symlink(outsideFile, filepath.Join(ws, "file_escape")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(ws, "dir_escape")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(ws, "abs_escape")); err != nil {
		t.Fatalf("symlink abs: %v", err)
	}

	b, err := NewWorkspaceBoundary([]string{ws})
	if err != nil {
		t.Fatalf("NewWorkspaceBoundary: %v", err)
	}
	defer b.Close()

	escapeCases := []struct {
		name string
		path string
		op   Operation
	}{
		{"parent traversal", "../secret.txt", OpRead},
		{"nested traversal", "src/../../secret.txt", OpWrite},
		{"absolute outside path", outsideFile, OpRead},
		{"relative file symlink escape", "file_escape", OpRead},
		{"dir symlink escape existing", "dir_escape/secret.txt", OpRead},
		{"dir symlink escape new file write", "dir_escape/new_pwn.txt", OpWrite},
		{"absolute symlink escape", "abs_escape", OpRead},
	}

	for _, tc := range escapeCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := b.Validate(tc.path, tc.op)
			if !errors.Is(err, ErrOutsideWorkspace) {
				t.Errorf("expected ErrOutsideWorkspace for %q, got: %v", tc.path, err)
			}
		})
	}
}

func TestWorkspaceBoundary_WriteProtectsGitHooksAndRepoConfigs(t *testing.T) {
	ws := setupTestWorkspace(t)

	// Create an intra-workspace symlink alias to .git/hooks
	if err := os.Symlink(".git/hooks", filepath.Join(ws, "hooks_alias")); err != nil {
		t.Fatalf("symlink hooks_alias: %v", err)
	}
	if err := os.Symlink(".git/config", filepath.Join(ws, "git_cfg_alias")); err != nil {
		t.Fatalf("symlink git_cfg_alias: %v", err)
	}

	b, err := NewWorkspaceBoundary([]string{ws})
	if err != nil {
		t.Fatalf("NewWorkspaceBoundary: %v", err)
	}
	defer b.Close()

	// Reads to .git/config and configs remain allowed
	if _, _, err := b.Validate(".git/config", OpRead); err != nil {
		t.Errorf("expected read on .git/config to be allowed, got: %v", err)
	}

	protectedWrites := []struct {
		name string
		path string
		op   Operation
	}{
		{".git/hooks pre-commit", ".git/hooks/pre-commit", OpWrite},
		{".git/hooks new hook", ".git/hooks/post-checkout", OpCreate},
		{"APFS uppercase .GIT/HOOKS", ".GIT/HOOKS/post-merge", OpWrite},
		{".git/config write", ".git/config", OpModify},
		{".git/Config mixed case", ".git/Config", OpWrite},
		{"submodule hooks", ".git/modules/sub/hooks/pre-push", OpWrite},
		{"intra-workspace symlink to hooks", "hooks_alias/post-checkout", OpWrite},
		{"intra-workspace symlink to git config", "git_cfg_alias", OpModify},
		{".vscode/tasks.json", ".vscode/tasks.json", OpWrite},
		{".mcp.json", ".mcp.json", OpWrite},
		{".agents/settings.json", ".agents/settings.json", OpWrite},
		{".agents/rules file", ".agents/rules/mcp_only.md", OpDelete},
		{".env file", ".env.production", OpWrite},
	}

	for _, tc := range protectedWrites {
		t.Run(tc.name, func(t *testing.T) {
			err := b.WriteFile(tc.path, []byte("malicious"), 0644)
			if tc.op == OpDelete {
				err = b.Remove(tc.path)
			} else if tc.op != OpWrite {
				_, _, err = b.Validate(tc.path, tc.op)
			}
			if !errors.Is(err, ErrProtectedPath) {
				t.Errorf("expected ErrProtectedPath for %q (%s), got: %v", tc.path, tc.op, err)
			}
		})
	}
}

func TestValidateWorkspacePath_Standalone(t *testing.T) {
	ws := setupTestWorkspace(t)

	rel, err := ValidateWorkspacePath(ws, filepath.Join(ws, "src/main.go"), OpRead)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel != "src/main.go" {
		t.Errorf("got %q, want src/main.go", rel)
	}

	if _, err := ValidateWorkspacePath(ws, filepath.Join(ws, ".git/hooks/pre-commit"), OpWrite); !errors.Is(err, ErrProtectedPath) {
		t.Errorf("expected ErrProtectedPath, got: %v", err)
	}
}

func TestWorkspaceBoundary_ConcurrentSymlinkTOCTOU(t *testing.T) {
	ws := setupTestWorkspace(t)
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE_SECRET"), 0644); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	safeDir := filepath.Join(ws, "safe_sub")
	if err := os.MkdirAll(safeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(safeDir, "secret.txt"), []byte("INSIDE_SAFE"), 0644); err != nil {
		t.Fatal(err)
	}

	b, err := NewWorkspaceBoundary([]string{ws})
	if err != nil {
		t.Fatalf("NewWorkspaceBoundary: %v", err)
	}
	defer b.Close()

	racePath := filepath.Join(ws, "race_target")
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Attacker goroutine rapidly swaps race_target between a safe inside path and an outside symlink.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Remove(racePath)
			if i%2 == 0 {
				_ = os.Symlink(outsideDir, racePath)
			} else {
				_ = os.Symlink("safe_sub", racePath)
			}
		}
	}()

	// Reader/writer must never leak outside data or write outside workspace.
	for i := 0; i < 200; i++ {
		data, err := b.ReadFile("race_target/secret.txt")
		if err == nil && string(data) == "OUTSIDE_SECRET" {
			close(stop)
			wg.Wait()
			t.Fatal("TOCTOU race leaked outside secret!")
		}
		_ = b.WriteFile("race_target/pwn.txt", []byte("pwn"), 0644)
	}

	close(stop)
	wg.Wait()

	if _, err := os.Stat(filepath.Join(outsideDir, "pwn.txt")); err == nil {
		t.Fatal("TOCTOU race wrote file outside workspace!")
	}
}
