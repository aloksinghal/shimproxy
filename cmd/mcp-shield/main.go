package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aloksinghal/shimproxy/pkg/audit"
	"github.com/aloksinghal/shimproxy/pkg/boundary"
	"github.com/aloksinghal/shimproxy/pkg/integrity"
	"github.com/aloksinghal/shimproxy/pkg/policy"
	"github.com/aloksinghal/shimproxy/pkg/proxy"
	"github.com/aloksinghal/shimproxy/pkg/sandbox"
	"github.com/aloksinghal/shimproxy/pkg/transport"
)

type TrafficLogger struct {
	file    *os.File
	verbose bool
	tag     string
	mu      sync.Mutex
}

func (l *TrafficLogger) Log(direction string, data []byte, note string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	ts := time.Now().Format("2006-01-02 15:04:05.000")
	var line string
	if note != "" {
		line = fmt.Sprintf("[%s] [%s] %s: %s\n", ts, l.tag, direction, note)
	} else {
		line = fmt.Sprintf("[%s] [%s] %s (%d bytes): %s\n", ts, l.tag, direction, len(data), string(data))
	}

	if l.file != nil {
		_, _ = l.file.WriteString(line)
		_ = l.file.Sync()
	}

	if l.verbose {
		_, _ = os.Stderr.WriteString(line)
	}
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			runServe(os.Args[2:])
			return
		case "bridge":
			runBridge(os.Args[2:])
			return
		case "wrap":
			runWrap(os.Args[2:])
			return
		case "unwrap":
			runUnwrap(os.Args[2:])
			return
		case "jail":
			runJail(os.Args[2:])
			return
		case "pin":
			runPin(os.Args[2:])
			return
		case "keygen":
			runKeygen(os.Args[2:])
			return
		}
	}

	var (
		maxSize            int64
		graceSec           int
		clearEnv           bool
		inheritList        string
		logFilePath        string
		auditLogPath       string
		logTag             string
		verbose            bool
		workspaceList      string
		pinFilePath        string
		pubKeyHex          string
		binarySHA256       string
		requireSignature   bool
		gateDestructive    bool
		wrapUntrusted      bool
		dockerAllowNetwork bool
		dockerAllowMounts  string
	)

	flag.Int64Var(&maxSize, "max-size", transport.DefaultMaxMessageSize, "Maximum JSON-RPC message size in bytes")
	flag.IntVar(&graceSec, "grace-period", 3, "Grace period in seconds for SIGTERM before escalating to SIGKILL")
	flag.BoolVar(&clearEnv, "clear-env", false, "Start with an empty environment for the upstream process")
	flag.StringVar(&inheritList, "inherit-env", "", "Strict allowlist of comma-separated host environment variables to pass to upstream")
	flag.StringVar(&logFilePath, "log-file", "", "Path to traffic audit log file (appends every request/response)")
	flag.StringVar(&auditLogPath, "audit-log", "", "Path to structured NDJSON audit log file")
	flag.StringVar(&logTag, "tag", "mcp-shield", "Identifier tag for logging")
	flag.BoolVar(&verbose, "verbose", false, "Mirror traffic logs to stderr (visible in Antigravity MCP logs)")
	flag.StringVar(&workspaceList, "workspace", "", "Comma-separated workspace root(s) for os.OpenRoot boundary confinement and .git/hooks protection")
	flag.StringVar(&pinFilePath, "pin-file", "", "Path to JSON cryptographic ServerPin manifest for anti-rug-pull verification")
	flag.StringVar(&pubKeyHex, "pubkey", "", "Hex-encoded Ed25519 public key for ServerPin signature verification")
	flag.StringVar(&binarySHA256, "binary-sha256", "", "Expected SHA-256 hex digest of upstream executable")
	flag.BoolVar(&requireSignature, "require-signature", false, "Fail closed if ServerPin manifest lacks a valid Ed25519 signature")
	flag.BoolVar(&gateDestructive, "gate-destructive", false, "Fail closed on destructive tools whenever client lacks interactive elicitation")
	flag.BoolVar(&wrapUntrusted, "wrap-untrusted", true, "Wrap MCP tool outputs in untrusted-data boundaries")
	flag.BoolVar(&dockerAllowNetwork, "docker-allow-network", false, "Allow Docker container networking instead of enforcing --network none")
	flag.StringVar(&dockerAllowMounts, "docker-allow-mounts", "", "Comma-separated host directories allowed for Docker bind mounts")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s serve [-config shimproxy.json | -upstream URL] [flags]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s bridge [flags] (stdio-to-remote Streamable HTTP bridge)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s wrap [-file path] [-audit-log path] (auto-wrap MCP client configs)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s unwrap [-file path] (restore MCP client configs from .bak)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s [flags] -- <upstream-command> [args...] (local stdio proxy)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s pin [flags] -- <upstream-command> [args...] (generate cryptographic ServerPin)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s keygen [flags] (generate Ed25519 keypair)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s jail [flags] -- <command> [args...] (kernel Seatbelt jail)\n\nFlags:\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	upstreamPath := args[0]
	upstreamArgs := args[1:]

	inherits := splitCSV(inheritList)
	allowedMounts := splitCSV(dockerAllowMounts)
	workspaces := splitCSV(workspaceList)

	var trafficLogger *TrafficLogger
	if logFilePath != "" || verbose {
		var f *os.File
		if logFilePath != "" {
			var err error
			f, err = os.OpenFile(logFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
			if err != nil {
				log.Printf("[mcp-shield] warning: could not open log file %s: %v", logFilePath, err)
			}
		}
		trafficLogger = &TrafficLogger{
			file:    f,
			verbose: verbose,
			tag:     logTag,
		}
	}

	var auditLogger *audit.Logger
	var auditFile *os.File
	if auditLogPath != "" {
		f, err := os.OpenFile(auditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			log.Fatalf("[mcp-shield] failed to open audit log %s: %v", auditLogPath, err)
		}
		auditFile = f
		defer auditFile.Close()
		auditLogger = audit.NewLogger(f, logTag)
	}

	var wsBoundary *boundary.WorkspaceBoundary
	if len(workspaces) > 0 {
		var err error
		wsBoundary, err = boundary.NewWorkspaceBoundary(workspaces)
		if err != nil {
			log.Fatalf("[mcp-shield] failed to initialize os.OpenRoot boundary: %v", err)
		}
		defer wsBoundary.Close()
	}

	var verifiers []integrity.Verifier
	if pubKeyHex != "" {
		rawPub, err := loadHexKey(pubKeyHex)
		if err != nil {
			log.Fatalf("[mcp-shield] invalid -pubkey: %v", err)
		}
		v, err := integrity.NewEd25519Verifier(ed25519.PublicKey(rawPub))
		if err != nil {
			log.Fatalf("[mcp-shield] invalid Ed25519 public key: %v", err)
		}
		verifiers = append(verifiers, v)
	}
	pinValidator := integrity.NewPinValidator(verifiers...)

	var serverPin *integrity.ServerPin
	if pinFilePath != "" {
		rawPin, err := os.ReadFile(pinFilePath)
		if err != nil {
			log.Fatalf("[mcp-shield] failed to read pin file %s: %v", pinFilePath, err)
		}
		var sp integrity.ServerPin
		if err := json.Unmarshal(rawPin, &sp); err != nil {
			log.Fatalf("[mcp-shield] invalid pin file %s: %v", pinFilePath, err)
		}
		if err := pinValidator.VerifyManifestSignature(&sp, requireSignature); err != nil {
			log.Fatalf("[mcp-shield] pin manifest signature verification failed: %v", err)
		}
		serverPin = &sp
	}

	// Verify pinned upstream binary SHA-256 before spawning subprocess
	expectedBinHash := binarySHA256
	if expectedBinHash == "" && serverPin != nil {
		expectedBinHash = serverPin.BinarySHA256
	}
	if expectedBinHash != "" {
		resolvedBin, err := exec.LookPath(upstreamPath)
		if err != nil {
			log.Fatalf("[mcp-shield] failed to locate upstream binary %s: %v", upstreamPath, err)
		}
		if err := pinValidator.VerifyBinary(resolvedBin, expectedBinHash); err != nil {
			if auditLogger != nil {
				auditLogger.Log(audit.Record{
					Method:   "process/start",
					Target:   resolvedBin,
					Decision: audit.DecisionDeny,
					Reason:   err.Error(),
				})
			}
			log.Fatalf("[mcp-shield] binary integrity verification failed: %v", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	runner := sandbox.NewRunner()
	proc, err := runner.Start(ctx, sandbox.Config{
		Path:       upstreamPath,
		Args:       upstreamArgs,
		ClearEnv:   clearEnv,
		InheritEnv: inherits,
		Docker: sandbox.DockerPolicy{
			AllowNetwork:  dockerAllowNetwork,
			AllowedMounts: allowedMounts,
		},
		GracePeriod: time.Duration(graceSec) * time.Second,
	})
	if err != nil {
		log.Fatalf("[mcp-shield] failed to start upstream command %s: %v", upstreamPath, err)
	}
	defer proc.Kill()

	if trafficLogger != nil {
		trafficLogger.Log("PROCESS_START", nil, fmt.Sprintf("Started upstream %s (pid: %d)", upstreamPath, proc.Pid()))
	}

	// Stream upstream stderr to host stderr for diagnostic logs
	go func() {
		_, _ = io.Copy(os.Stderr, proc.Stderr())
	}()

	clientTransport := transport.NewStdioTransport(os.Stdin, os.Stdout, maxSize)
	upstreamTransport := sandbox.NewTransport(proc, maxSize)

	var elicitBridge *policy.ElicitationBridge
	if gateDestructive {
		elicitBridge = policy.NewElicitationBridge(func(pCtx context.Context, payload []byte) error {
			return clientTransport.WriteMessage(pCtx, payload)
		}, 30*time.Second)
	}

	mediator := proxy.NewMediator(proxy.Options{
		Boundary:                 wsBoundary,
		PinValidator:             pinValidator,
		ServerPin:                serverPin,
		RequirePin:               serverPin != nil,
		RequireSignature:         requireSignature,
		EnforceDestructiveGating: gateDestructive,
		WrapUntrustedOutputs:     wrapUntrusted,
		Prompter:                 elicitBridge,
		AuditLogger:              auditLogger,
	})

	errChan := make(chan error, 2)

	// Forward client (Antigravity) -> upstream MCP server
	go func() {
		defer proc.Stdin().Close()
		var inFlight sync.WaitGroup
		defer inFlight.Wait()
		for {
			msg, err := clientTransport.ReadMessage(ctx)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
					return
				}

				// If malformed or oversized, reject early with JSON-RPC -32700 Parse error
				if errors.Is(err, transport.ErrPayloadTooLarge) || errors.Is(err, transport.ErrInvalidUTF8) {
					if trafficLogger != nil {
						trafficLogger.Log("BLOCKED_INGRESS", nil, fmt.Sprintf("Rejected frame: %v", err))
					}

					resp := transport.NewParseErrorResponse(err.Error())
					if respBytes, mErr := resp.Marshal(); mErr == nil {
						_ = clientTransport.WriteMessage(ctx, respBytes)
						if trafficLogger != nil {
							trafficLogger.Log("EGRESS_ERROR_RESPONSE", respBytes, "")
						}
					}
					continue
				}

				errChan <- fmt.Errorf("client read error: %w", err)
				return
			}

			// Deliver client replies belonging to pending elicitation/create prompts.
			if elicitBridge != nil && elicitBridge.ResolveResponse(msg) {
				continue
			}

			dispatch := func(raw []byte) {
				forwardMsg, errResp := mediator.InspectClientMessage(ctx, raw)
				if errResp != nil {
					if trafficLogger != nil {
						trafficLogger.Log("BLOCKED_POLICY", errResp, "")
					}
					_ = clientTransport.WriteMessage(ctx, errResp)
					return
				}

				if trafficLogger != nil {
					trafficLogger.Log("CLIENT -> SERVER", forwardMsg, "")
				}

				if err := upstreamTransport.WriteMessage(ctx, forwardMsg); err != nil {
					select {
					case errChan <- fmt.Errorf("upstream write error: %w", err):
					default:
					}
				}
			}

			if elicitBridge != nil {
				inFlight.Add(1)
				go func(raw []byte) {
					defer inFlight.Done()
					dispatch(raw)
				}(msg)
				continue
			}
			dispatch(msg)
		}
	}()

	// Forward upstream MCP server -> client (Antigravity)
	go func() {
		for {
			msg, err := upstreamTransport.ReadMessage(ctx)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
					errChan <- nil
					return
				}

				errChan <- fmt.Errorf("upstream read error: %w", err)
				return
			}

			outMsg := mediator.InspectServerMessage(ctx, msg)
			if trafficLogger != nil {
				trafficLogger.Log("SERVER -> CLIENT", outMsg, "")
			}

			if err := clientTransport.WriteMessage(ctx, outMsg); err != nil {
				errChan <- fmt.Errorf("client write error: %w", err)
				return
			}
		}
	}()

	// Wait for stream closure or cancellation
	select {
	case <-ctx.Done():
	case <-errChan:
		stop()
	}

	_ = proc.Wait()
	if trafficLogger != nil {
		trafficLogger.Log("PROCESS_EXIT", nil, fmt.Sprintf("Upstream process %s exited", upstreamPath))
		if trafficLogger.file != nil {
			_ = trafficLogger.file.Close()
		}
	}
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(s, ",") {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// runJail executes the target command inside a macOS kernel Seatbelt jail.
func runJail(args []string) {
	jailFlags := flag.NewFlagSet("jail", flag.ExitOnError)
	var (
		workspace string
		denyList  string
	)

	jailFlags.StringVar(&workspace, "workspace", "", "Path to allowed workspace (defaults to CWD)")
	jailFlags.StringVar(&denyList, "deny", "", "Comma-separated paths to block (defaults to Desktop, Downloads, .ssh, .aws)")

	_ = jailFlags.Parse(args)
	cmdArgs := jailFlags.Args()

	if len(cmdArgs) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: mcp-shield jail [flags] -- <command> [args...]\n")
		os.Exit(1)
	}

	if workspace == "" {
		var err error
		workspace, err = os.Getwd()
		if err != nil {
			log.Fatalf("[mcp-shield jail] failed to get current directory: %v", err)
		}
	}

	homeDir, _ := os.UserHomeDir()
	var deniedPaths []string

	if denyList != "" {
		for _, p := range strings.Split(denyList, ",") {
			trimmed := strings.TrimSpace(p)
			if trimmed != "" {
				if strings.HasPrefix(trimmed, "~") {
					trimmed = filepath.Join(homeDir, strings.TrimPrefix(trimmed, "~"))
				}
				deniedPaths = append(deniedPaths, trimmed)
			}
		}
	} else if homeDir != "" {
		deniedPaths = []string{
			filepath.Join(homeDir, "Desktop"),
			filepath.Join(homeDir, "Downloads"),
			filepath.Join(homeDir, "Documents"),
			filepath.Join(homeDir, ".ssh"),
			filepath.Join(homeDir, ".aws"),
			filepath.Join(homeDir, ".gnupg"),
		}
	}

	targetCmd := cmdArgs[0]
	targetArgs := cmdArgs[1:]

	resolvedCmd, err := exec.LookPath(targetCmd)
	if err != nil {
		log.Fatalf("[mcp-shield jail] command not found: %s", targetCmd)
	}

	// Generate kernel Seatbelt policy with explicit allow for workspace
	var sb strings.Builder
	sb.WriteString("(version 1)\n(allow default)\n")

	for _, denied := range deniedPaths {
		sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (subpath %q))\n", denied))
	}

	// Workspace exception allows full read/write inside current workspace
	sb.WriteString(fmt.Sprintf("(allow file-read* file-write* (subpath %q))\n", workspace))

	profile := sb.String()

	// Execute via sandbox-exec
	execArgs := append([]string{"-p", profile, resolvedCmd}, targetArgs...)
	child := exec.Command("sandbox-exec", execArgs...)
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Env = os.Environ()

	if err := child.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}
