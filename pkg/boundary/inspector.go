package boundary

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var (
	ErrOutsideWorkspace = errors.New("mcp-shield: path escapes workspace root boundary")
	ErrProtectedPath    = errors.New("mcp-shield: write/modify operation blocked on protected repository or config path")
	ErrInvalidPath      = errors.New("mcp-shield: invalid or malformed path")
)

// Operation classifies the filesystem intent being validated.
type Operation int

const (
	OpRead Operation = iota
	OpWrite
	OpModify
	OpCreate
	OpDelete
	OpRename
	OpChmod
	OpSymlink
)

func (op Operation) IsMutating() bool {
	return op != OpRead
}

func (op Operation) String() string {
	switch op {
	case OpRead:
		return "read"
	case OpWrite:
		return "write"
	case OpModify:
		return "modify"
	case OpCreate:
		return "create"
	case OpDelete:
		return "delete"
	case OpRename:
		return "rename"
	case OpChmod:
		return "chmod"
	case OpSymlink:
		return "symlink"
	default:
		return "unknown"
	}
}

type pinnedRoot struct {
	rawPath      string
	resolvedPath string
	root         *os.Root
}

// WorkspaceBoundary enforces file-descriptor-pinned workspace confinement using
// Go's os.OpenRoot and blocks write/modify operations to .git/hooks, .git/config,
// and sensitive workspace configuration files.
type WorkspaceBoundary struct {
	roots              []pinnedRoot
	extraProtectedRel  []string
}

// NewWorkspaceBoundary opens os.Root descriptors for all authorized workspace roots.
func NewWorkspaceBoundary(workspaceRoots []string, extraProtected ...string) (*WorkspaceBoundary, error) {
	if len(workspaceRoots) == 0 {
		return nil, fmt.Errorf("%w: at least one workspace root is required", ErrInvalidPath)
	}

	b := &WorkspaceBoundary{
		extraProtectedRel: normalizePatterns(extraProtected),
	}

	for _, raw := range workspaceRoots {
		if raw == "" {
			_ = b.Close()
			return nil, fmt.Errorf("%w: empty workspace root", ErrInvalidPath)
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			_ = b.Close()
			return nil, fmt.Errorf("failed to resolve workspace root %q: %w", raw, err)
		}
		r, err := os.OpenRoot(abs)
		if err != nil {
			_ = b.Close()
			return nil, fmt.Errorf("failed to open os.Root for %q: %w", abs, err)
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			resolved = abs
		}
		b.roots = append(b.roots, pinnedRoot{
			rawPath:      filepath.Clean(abs),
			resolvedPath: filepath.Clean(resolved),
			root:         r,
		})
	}

	return b, nil
}

// Close closes all underlying os.Root file descriptors.
func (b *WorkspaceBoundary) Close() error {
	var errs []error
	for _, pr := range b.roots {
		if pr.root != nil {
			if err := pr.root.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// ValidateWorkspacePath validates targetPath against workspaceRoot using os.OpenRoot
// and checks repository write protections for the given operation.
// It returns the validated relative path within the workspace root.
func ValidateWorkspacePath(workspaceRoot, targetPath string, op Operation) (string, error) {
	b, err := NewWorkspaceBoundary([]string{workspaceRoot})
	if err != nil {
		return "", err
	}
	defer b.Close()

	_, rel, err := b.Validate(targetPath, op)
	return rel, err
}

// Validate checks targetPath against the pinned os.Root boundaries and repo write-protections.
// It returns the matching *os.Root and the validated relative path within that root.
func (b *WorkspaceBoundary) Validate(targetPath string, op Operation) (*os.Root, string, error) {
	if targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return nil, "", ErrInvalidPath
	}

	for _, pr := range b.roots {
		rel, ok := toRelativePath(pr, targetPath)
		if !ok {
			continue
		}

		// Verify path traversal and symlinks strictly via the FD-pinned os.Root.
		resolvedRel, err := verifyWithinOSRoot(pr.root, rel)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrOutsideWorkspace, err)
		}

		// Check both the requested relative path and the symlink-resolved intra-root path
		// so symlinks like `alias -> .git/hooks` cannot bypass write protection.
		if op.IsMutating() {
			if blocked, reason := isProtectedPath(rel, b.extraProtectedRel); blocked {
				return nil, "", fmt.Errorf("%w: %s (%s)", ErrProtectedPath, rel, reason)
			}
			if resolvedRel != "" && resolvedRel != rel {
				if blocked, reason := isProtectedPath(resolvedRel, b.extraProtectedRel); blocked {
					return nil, "", fmt.Errorf("%w: %s resolves to protected target %s (%s)", ErrProtectedPath, rel, resolvedRel, reason)
				}
			}
		}

		return pr.root, rel, nil
	}

	return nil, "", fmt.Errorf("%w: %q is not inside any authorized workspace root", ErrOutsideWorkspace, targetPath)
}

// OpenFile opens a file pinned to the workspace os.Root after enforcing boundary and write protections.
func (b *WorkspaceBoundary) OpenFile(targetPath string, flag int, perm fs.FileMode) (*os.File, error) {
	op := OpRead
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_CREATE|os.O_TRUNC) != 0 {
		op = OpWrite
	}

	root, rel, err := b.Validate(targetPath, op)
	if err != nil {
		return nil, err
	}
	return root.OpenFile(rel, flag, perm)
}

// ReadFile reads a file pinned to the workspace os.Root.
func (b *WorkspaceBoundary) ReadFile(targetPath string) ([]byte, error) {
	root, rel, err := b.Validate(targetPath, OpRead)
	if err != nil {
		return nil, err
	}
	return root.ReadFile(rel)
}

// WriteFile writes a file pinned to the workspace os.Root after verifying repo config protections.
func (b *WorkspaceBoundary) WriteFile(targetPath string, data []byte, perm fs.FileMode) error {
	root, rel, err := b.Validate(targetPath, OpWrite)
	if err != nil {
		return err
	}
	return root.WriteFile(rel, data, perm)
}

// Remove deletes a file pinned to the workspace os.Root after verifying repo config protections.
func (b *WorkspaceBoundary) Remove(targetPath string) error {
	root, rel, err := b.Validate(targetPath, OpDelete)
	if err != nil {
		return err
	}
	return root.Remove(rel)
}

// toRelativePath converts targetPath into a clean slash-separated path relative to pr,
// returning false if targetPath lies outside pr.
func toRelativePath(pr pinnedRoot, targetPath string) (string, bool) {
	cleaned := filepath.Clean(targetPath)
	if !filepath.IsAbs(cleaned) {
		// Relative paths are evaluated against the root directly.
		if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return "", false
		}
		return filepath.ToSlash(cleaned), true
	}

	// Try matching against both rawPath and symlink-resolved resolvedPath
	// (e.g., macOS /var vs /private/var or /tmp vs /private/tmp).
	for _, base := range []string{pr.rawPath, pr.resolvedPath} {
		if base == "" {
			continue
		}
		rel, err := filepath.Rel(base, cleaned)
		if err != nil {
			continue
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return filepath.ToSlash(rel), true
	}

	return "", false
}

// verifyWithinOSRoot traverses components of rel through the FD-pinned os.Root.
// If any symlink points outside the os.Root, os.Root rejects it at the FD level.
// It also returns the intra-root symlink-resolved path for secondary protection checks.
func verifyWithinOSRoot(root *os.Root, rel string) (string, error) {
	rel = path.Clean(filepath.ToSlash(rel))
	if rel == "." || rel == "" {
		if _, err := root.Stat("."); err != nil {
			return "", err
		}
		return ".", nil
	}
	if strings.HasPrefix(rel, "/") || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", errors.New("path escapes workspace root")
	}

	// Fast path: if target exists, root.Lstat validates the parent chain via os.Root
	// (which blocks any parent symlink escaping the root).
	// If target is a symlink or has intra-root symlinks in parents, resolve them inside root.
	parts := strings.Split(rel, "/")
	cur := "."
	const maxSymlinkHops = 40
	hops := 0

	for i := 0; i < len(parts); i++ {
		seg := parts[i]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", errors.New("parent traversal escapes root")
		}

		candidate := seg
		if cur != "." {
			candidate = cur + "/" + seg
		}

		info, err := root.Lstat(candidate)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Remaining components don't exist yet (e.g., creating a new file).
				// All existing parent components have already been verified inside root!
				for j := i; j < len(parts); j++ {
					if parts[j] == ".." {
						return "", errors.New("parent traversal escapes root")
					}
					if cur == "." {
						cur = parts[j]
					} else {
						cur = cur + "/" + parts[j]
					}
				}
				return cur, nil
			}
			// os.Root returns errors (e.g., "path escapes from parent") when any
			// symlink in the chain escapes the root FD.
			return "", err
		}

		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", errors.New("too many symbolic links")
			}

			target, err := root.Readlink(candidate)
			if err != nil {
				return "", err
			}
			targetSlash := filepath.ToSlash(target)
			if strings.HasPrefix(targetSlash, "/") {
				return "", fmt.Errorf("absolute symlink %q escapes root", target)
			}

			// Re-resolve relative symlink target inside root
			joined := path.Join(cur, targetSlash)
			if joined == ".." || strings.HasPrefix(joined, "../") {
				return "", fmt.Errorf("symlink %q escapes root", target)
			}

			// Verify os.Root itself accepts the resolved path if it exists
			if _, statErr := root.Stat(candidate); statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
				return "", statErr
			}

			// Restart traversal from resolved target + remaining segments
			remaining := parts[i+1:]
			if joined == "." {
				parts = remaining
			} else {
				parts = append(strings.Split(joined, "/"), remaining...)
			}
			cur = "."
			i = -1
			continue
		}

		cur = candidate
	}

	return cur, nil
}

func normalizePatterns(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		clean := strings.ToLower(strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./"))
		if clean != "" && clean != "." {
			out = append(out, clean)
		}
	}
	return out
}

// isProtectedPath checks if a root-relative path targets .git/hooks, .git/config,
// or sensitive workspace configuration files. Comparison is case-insensitive to protect
// case-insensitive filesystems such as macOS APFS.
func isProtectedPath(rel string, extraPatterns []string) (bool, string) {
	norm := strings.ToLower(strings.TrimPrefix(path.Clean(filepath.ToSlash(rel)), "./"))
	if norm == "." || norm == "" {
		return false, ""
	}

	parts := strings.Split(norm, "/")

	// 1. Protect .git/hooks (any depth, including submodule hooks like .git/modules/*/hooks)
	for i := 0; i < len(parts); i++ {
		if parts[i] == ".git" && i+1 < len(parts) {
			next := parts[i+1]
			switch next {
			case "hooks":
				return true, ".git/hooks is write-protected against persistent RCE triggers"
			case "config":
				return true, ".git/config is write-protected against arbitrary command/hook injection"
			case "info":
				return true, ".git/info is write-protected"
			case "modules":
				// Block .git/modules/<name>/hooks or .git/modules/<name>/config
				for j := i + 2; j < len(parts); j++ {
					if parts[j] == "hooks" || parts[j] == "config" {
						return true, ".git submodule hooks/config are write-protected"
					}
				}
			}
		}
	}

	// 2. Sensitive repository & agent configuration files
	protectedExact := map[string]string{
		".gitconfig":                 "git configuration is write-protected",
		".gitmodules":                "gitmodules is write-protected",
		".mcp.json":                  "MCP client config is write-protected",
		"mcp_config.json":            "MCP client config is write-protected",
		".cursor/mcp.json":           "Cursor MCP config is write-protected",
		".vscode/settings.json":      "IDE settings are write-protected",
		".vscode/tasks.json":         "IDE tasks (auto-run RCE surface) are write-protected",
		".vscode/launch.json":        "IDE launch configs are write-protected",
		".agents/settings.json":      "agent security policy is write-protected",
		".agents/hooks.json":         "agent lifecycle hooks are write-protected",
		".gemini/settings.json":      "agent settings are write-protected",
		".claude/settings.json":      "agent settings are write-protected",
		".claude/settings.local.json": "agent settings are write-protected",
	}
	if reason, ok := protectedExact[norm]; ok {
		return true, reason
	}

	// Protect directories like .agents/rules/*
	if norm == ".agents/rules" || strings.HasPrefix(norm, ".agents/rules/") {
		return true, "agent enforcement rules are write-protected"
	}

	// Protect .env files at workspace root or nested directories
	base := parts[len(parts)-1]
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true, "environment secret files are write-protected"
	}

	for _, pat := range extraPatterns {
		if norm == pat || strings.HasPrefix(norm, pat+"/") {
			return true, "matched custom protected pattern"
		}
	}

	return false, ""
}
