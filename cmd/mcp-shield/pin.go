package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/integrity"
	"github.com/aloksinghal/shimproxy/pkg/sandbox"
	"github.com/aloksinghal/shimproxy/pkg/transport"
)

func loadHexKey(value string) ([]byte, error) {
	trimmed := strings.TrimSpace(value)
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("failed reading key file %q: %w", trimmed, err)
		}
		trimmed = strings.TrimSpace(string(raw))
	}
	return hex.DecodeString(trimmed)
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	var (
		outPriv string
		outPub  string
	)
	fs.StringVar(&outPriv, "out-priv", "", "Output file path for hex-encoded Ed25519 private key (0600)")
	fs.StringVar(&outPub, "out-pub", "", "Output file path for hex-encoded Ed25519 public key (0644)")
	_ = fs.Parse(args)

	pub, priv, err := integrity.GenerateEd25519Keypair()
	if err != nil {
		log.Fatalf("[mcp-shield keygen] failed generating keypair: %v", err)
	}

	pubHex := hex.EncodeToString(pub)
	privHex := hex.EncodeToString(priv)

	if outPriv != "" {
		if err := os.WriteFile(outPriv, []byte(privHex+"\n"), 0600); err != nil {
			log.Fatalf("[mcp-shield keygen] failed writing private key: %v", err)
		}
	}
	if outPub != "" {
		if err := os.WriteFile(outPub, []byte(pubHex+"\n"), 0644); err != nil {
			log.Fatalf("[mcp-shield keygen] failed writing public key: %v", err)
		}
	}

	if outPriv == "" && outPub == "" {
		fmt.Printf("PUBLIC_KEY=%s\nPRIVATE_KEY=%s\n", pubHex, privHex)
	} else {
		fmt.Fprintf(os.Stderr, "[mcp-shield keygen] generated Ed25519 keypair (pubkey: %s)\n", pubHex)
	}
}

func runPin(args []string) {
	fs := flag.NewFlagSet("pin", flag.ExitOnError)
	var (
		serverName  string
		outPath     string
		privKeySpec string
		timeout     time.Duration
		clearEnv    bool
		inheritList string
		maxSize     int64
	)

	fs.StringVar(&serverName, "name", "", "Server name recorded in pin manifest (defaults to upstream executable basename)")
	fs.StringVar(&outPath, "out", "", "Output path for ServerPin JSON manifest (defaults to stdout)")
	fs.StringVar(&privKeySpec, "privkey", "", "Optional hex Ed25519 private key or file path to sign the ServerPin manifest")
	fs.DurationVar(&timeout, "timeout", 15*time.Second, "Timeout for MCP initialize + tools/list handshake")
	fs.BoolVar(&clearEnv, "clear-env", false, "Start with an empty environment for the upstream process")
	fs.StringVar(&inheritList, "inherit-env", "", "Strict allowlist of comma-separated host environment variables")
	fs.Int64Var(&maxSize, "max-size", transport.DefaultMaxMessageSize, "Maximum JSON-RPC frame size in bytes")

	_ = fs.Parse(args)
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: mcp-shield pin [flags] -- <upstream-command> [args...]\n")
		os.Exit(1)
	}

	upstreamPath := cmdArgs[0]
	upstreamArgs := cmdArgs[1:]

	if serverName == "" {
		serverName = filepath.Base(upstreamPath)
	}

	var signer integrity.Signer
	if privKeySpec != "" {
		rawPriv, err := loadHexKey(privKeySpec)
		if err != nil {
			log.Fatalf("[mcp-shield pin] invalid -privkey: %v", err)
		}
		signer, err = integrity.NewEd25519Signer(ed25519.PrivateKey(rawPriv))
		if err != nil {
			log.Fatalf("[mcp-shield pin] invalid Ed25519 private key: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	pin, err := generatePinForServer(ctx, serverName, upstreamPath, upstreamArgs, clearEnv, splitCSV(inheritList), maxSize, signer)
	if err != nil {
		log.Fatalf("[mcp-shield pin] %v", err)
	}

	encoded, err := json.MarshalIndent(pin, "", "  ")
	if err != nil {
		log.Fatalf("[mcp-shield pin] failed marshaling pin manifest: %v", err)
	}
	encoded = append(encoded, '\n')

	if outPath != "" {
		if err := os.WriteFile(outPath, encoded, 0644); err != nil {
			log.Fatalf("[mcp-shield pin] failed writing %s: %v", outPath, err)
		}
		fmt.Fprintf(os.Stderr, "[mcp-shield pin] pinned %d tools for %s -> %s\n", len(pin.Tools), serverName, outPath)
		return
	}

	_, _ = os.Stdout.Write(encoded)
}

func generatePinForServer(
	ctx context.Context,
	serverName string,
	upstreamPath string,
	upstreamArgs []string,
	clearEnv bool,
	inheritEnv []string,
	maxSize int64,
	signer integrity.Signer,
) (*integrity.ServerPin, error) {
	resolvedBin, err := exec.LookPath(upstreamPath)
	if err != nil {
		return nil, fmt.Errorf("failed to locate upstream binary %q: %w", upstreamPath, err)
	}

	runner := sandbox.NewRunner()
	proc, err := runner.Start(ctx, sandbox.Config{
		Path:       resolvedBin,
		Args:       upstreamArgs,
		ClearEnv:   clearEnv,
		InheritEnv: inheritEnv,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to start upstream server: %w", err)
	}
	defer func() {
		_ = proc.Kill()
		_ = proc.Wait()
	}()

	tr := sandbox.NewTransport(proc, maxSize)

	initReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"mcp-shield-pin","version":"1.0.0"}}}`)
	if err := tr.WriteMessage(ctx, initReq); err != nil {
		return nil, fmt.Errorf("failed sending initialize: %w", err)
	}
	if _, err := readResponseForID(ctx, tr, 1); err != nil {
		return nil, fmt.Errorf("initialize failed: %w", err)
	}

	notif := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
	if err := tr.WriteMessage(ctx, notif); err != nil {
		return nil, fmt.Errorf("failed sending notifications/initialized: %w", err)
	}

	listReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if err := tr.WriteMessage(ctx, listReq); err != nil {
		return nil, fmt.Errorf("failed sending tools/list: %w", err)
	}
	listResult, err := readResponseForID(ctx, tr, 2)
	if err != nil {
		return nil, fmt.Errorf("tools/list failed: %w", err)
	}

	var parsed struct {
		Tools []integrity.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(listResult, &parsed); err != nil {
		return nil, fmt.Errorf("failed parsing tools/list result: %w", err)
	}

	return integrity.CreateServerPin(serverName, resolvedBin, parsed.Tools, signer)
}

func readResponseForID(ctx context.Context, tr *transport.StdioTransport, expectedID int) (json.RawMessage, error) {
	for {
		msg, err := tr.ReadMessage(ctx)
		if err != nil {
			return nil, err
		}
		var env struct {
			ID     *int            `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(msg, &env); err != nil || env.ID == nil || *env.ID != expectedID {
			continue
		}
		if len(env.Error) > 0 && string(env.Error) != "null" {
			return nil, fmt.Errorf("server returned error: %s", string(env.Error))
		}
		return env.Result, nil
	}
}
