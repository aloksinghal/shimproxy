package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

func defaultClientConfigPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".gemini", "config", "mcp_config.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
	}
}

func runWrap(args []string) {
	fs := flag.NewFlagSet("wrap", flag.ExitOnError)
	var (
		filePath string
		binPath  string
		auditLog string
	)
	fs.StringVar(&filePath, "file", "", "Explicit MCP client config file path (defaults to auto-detecting Antigravity, Claude Desktop, Cursor)")
	fs.StringVar(&binPath, "bin", "", "Path to mcp-shield binary (defaults to current executable)")
	fs.StringVar(&auditLog, "audit-log", "", "Optional NDJSON audit log path added to wrapped servers")
	_ = fs.Parse(args)

	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			log.Fatalf("[mcp-shield wrap] failed to locate executable: %v", err)
		}
		binPath = exe
	}

	targets := resolveWrapTargets(filePath)
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "[mcp-shield wrap] no MCP client config files found (pass -file <path> to specify one)")
		return
	}

	for _, target := range targets {
		wrapped, skipped, err := wrapConfigFile(target, binPath, auditLog)
		if err != nil {
			log.Fatalf("[mcp-shield wrap] %s: %v", target, err)
		}
		fmt.Printf("[mcp-shield wrap] %s: wrapped=%d skipped=%d (backup: %s.bak)\n", target, wrapped, skipped, target)
	}
}

func runUnwrap(args []string) {
	fs := flag.NewFlagSet("unwrap", flag.ExitOnError)
	var filePath string
	fs.StringVar(&filePath, "file", "", "Explicit MCP client config file path to restore from .bak")
	_ = fs.Parse(args)

	targets := resolveWrapTargets(filePath)
	for _, target := range targets {
		if _, err := os.Stat(target + ".bak"); err != nil {
			continue
		}
		if err := unwrapConfigFile(target); err != nil {
			log.Fatalf("[mcp-shield unwrap] %s: %v", target, err)
		}
		fmt.Printf("[mcp-shield unwrap] restored %s from %s.bak\n", target, target)
	}
}

func resolveWrapTargets(explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}
	var out []string
	for _, p := range defaultClientConfigPaths() {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

func wrapConfigFile(path, shieldBin, auditLog string) (wrapped int, skipped int, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, 0, fmt.Errorf("invalid JSON: %w", err)
	}

	rawServers, ok := doc["mcpServers"].(map[string]any)
	if !ok || len(rawServers) == 0 {
		return 0, 0, nil
	}

	bakPath := path + ".bak"
	if _, statErr := os.Stat(bakPath); os.IsNotExist(statErr) {
		if err := os.WriteFile(bakPath, raw, info.Mode().Perm()); err != nil {
			return 0, 0, fmt.Errorf("failed writing backup %s: %w", bakPath, err)
		}
	}

	for name, entryRaw := range rawServers {
		entry, ok := entryRaw.(map[string]any)
		if !ok {
			skipped++
			continue
		}

		cmdStr, _ := entry["command"].(string)
		if isAlreadyWrapped(cmdStr, shieldBin) {
			skipped++
			continue
		}

		remoteURL, _ := entry["url"].(string)
		if remoteURL == "" {
			remoteURL, _ = entry["serverUrl"].(string)
		}

		if remoteURL != "" {
			newArgs := []string{"bridge", "-upstream", remoteURL, "-tag", name}
			if auditLog != "" {
				newArgs = append(newArgs, "-audit-log", auditLog)
			}
			delete(entry, "url")
			delete(entry, "serverUrl")
			entry["command"] = shieldBin
			entry["args"] = newArgs
			rawServers[name] = entry
			wrapped++
			continue
		}

		if cmdStr != "" {
			var origArgs []string
			if arr, ok := entry["args"].([]any); ok {
				for _, v := range arr {
					if s, ok := v.(string); ok {
						origArgs = append(origArgs, s)
					}
				}
			}
			newArgs := []string{"-tag", name}
			if auditLog != "" {
				newArgs = append(newArgs, "-audit-log", auditLog)
			}
			newArgs = append(newArgs, "--", cmdStr)
			newArgs = append(newArgs, origArgs...)
			entry["command"] = shieldBin
			entry["args"] = newArgs
			rawServers[name] = entry
			wrapped++
			continue
		}

		skipped++
	}

	doc["mcpServers"] = rawServers
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return 0, 0, err
	}
	out = append(out, '\n')
	if err := os.WriteFile(path, out, info.Mode().Perm()); err != nil {
		return 0, 0, err
	}
	return wrapped, skipped, nil
}

func unwrapConfigFile(path string) error {
	bakPath := path + ".bak"
	raw, err := os.ReadFile(bakPath)
	if err != nil {
		return err
	}
	info, err := os.Stat(bakPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, info.Mode().Perm()); err != nil {
		return err
	}
	return os.Remove(bakPath)
}

func isAlreadyWrapped(cmd, shieldBin string) bool {
	if cmd == "" {
		return false
	}
	if cmd == shieldBin {
		return true
	}
	base := strings.ToLower(filepath.Base(cmd))
	return base == "mcp-shield" || base == "mcp-shield.exe"
}
