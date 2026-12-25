package sandbox

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

var (
	ErrDangerousDockerFlag = errors.New("mcp-shield: dangerous docker flag rejected")
)

// DockerPolicy configures sanitization for containerized MCP servers (docker, podman, nerdctl).
type DockerPolicy struct {
	// AllowNetwork permits non-"none" networking when explicitly set to true.
	// By default (false), "--network none" is enforced.
	AllowNetwork bool

	// AllowedMounts lists host directories permitted as bind-mount sources.
	// Any host bind mount outside this list (and any socket mount) is stripped.
	AllowedMounts []string

	// StrictReject causes SanitizeDockerArgs to fail closed with an error
	// instead of silently stripping dangerous flags.
	StrictReject bool

	// Resource hardening flags injected on container run/create when set.
	MemoryLimitBytes int64
	CPUShares        int64
	ReadOnlyRootfs   bool
}

// IsContainerCommand reports whether path invokes a Docker-compatible container CLI.
func IsContainerCommand(cmdPath string) bool {
	base := strings.ToLower(filepath.Base(cmdPath))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "docker", "podman", "nerdctl":
		return true
	default:
		return false
	}
}

// SanitizeDockerArgs enforces "--network none" by default and strips dangerous
// flags (--privileged, host Docker socket mounts, arbitrary host volume binds,
// host namespace sharing, capability additions, and unconfined security options)
// before launching containerized MCP servers.
func SanitizeDockerArgs(args []string, policy DockerPolicy) (sanitized []string, stripped []string, err error) {
	if len(args) == 0 {
		return args, nil, nil
	}

	subcmdIdx := -1
	subcmd := ""
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		subcmdIdx = i
		subcmd = a
		break
	}

	// Only sanitize container execution subcommands.
	if subcmdIdx == -1 || (subcmd != "run" && subcmd != "create" && subcmd != "exec") {
		cp := make([]string, len(args))
		copy(cp, args)
		return cp, nil, nil
	}

	out := make([]string, 0, len(args)+2)
	// Preserve global docker flags prior to subcommand (though inspect for --host/-H?)
	out = append(out, args[:subcmdIdx+1]...)

	networkInjected := false
	if (subcmd == "run" || subcmd == "create") && !policy.AllowNetwork {
		out = append(out, "--network", "none")
		networkInjected = true
	}
	if subcmd == "run" || subcmd == "create" {
		if policy.ReadOnlyRootfs {
			out = append(out, "--read-only")
		}
		if policy.MemoryLimitBytes > 0 {
			out = append(out, "--memory", fmt.Sprintf("%d", policy.MemoryLimitBytes))
		}
		if policy.CPUShares > 0 {
			out = append(out, "--cpu-shares", fmt.Sprintf("%d", policy.CPUShares))
		}
	}

	// Flags that consume the next argument as a value (so we don't mistake their
	// value for the container IMAGE name).
	valueFlags := map[string]bool{
		"-e": true, "--env": true, "--env-file": true,
		"-l": true, "--label": true, "--label-file": true,
		"--name": true, "-u": true, "--user": true,
		"-w": true, "--workdir": true,
		"--entrypoint": true, "--platform": true, "--pull": true,
		"--memory": true, "-m": true, "--memory-swap": true,
		"--cpus": true, "--cpu-shares": true, "-c": true,
		"--pids-limit": true, "--restart": true, "--log-driver": true,
		"--log-opt": true, "--cidfile": true, "--ulimit": true,
		"--tmpfs": true, "--read-only": false,
		"--add-host": true, "--dns": true, "--hostname": true, "-h": true,
		"--cap-drop": true, "--ipc": true, "--pid": true, "--uts": true,
		"--userns": true, "--cgroupns": true,
		"--network": true, "--net": true,
		"-p": true, "--publish": true,
		"-v": true, "--volume": true, "--mount": true,
		"--cap-add": true, "--security-opt": true, "--device": true,
		"--volumes-from": true,
	}

	i := subcmdIdx + 1
	for i < len(args) {
		arg := args[i]

		// "--" explicitly ends flag parsing; remainder is image + command
		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}

		// First non-flag token is the IMAGE (or container name for exec).
		// Everything from here onward belongs to the container's inner command.
		if !strings.HasPrefix(arg, "-") {
			out = append(out, args[i:]...)
			break
		}

		name, val, hasEq := strings.Cut(arg, "=")

		// 1. Strip --privileged
		if name == "--privileged" {
			if !hasEq || strings.ToLower(val) != "false" {
				if err := recordStripped(&stripped, arg, policy.StrictReject); err != nil {
					return nil, stripped, err
				}
				i++
				continue
			}
		}

		// 2. Strip --cap-add, --device, --volumes-from
		if name == "--cap-add" || name == "--device" || name == "--volumes-from" {
			consumed := arg
			if !hasEq && i+1 < len(args) {
				consumed = arg + " " + args[i+1]
				i++
			}
			if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
				return nil, stripped, err
			}
			i++
			continue
		}

		// 3. Strip host namespace flags (--pid=host, --ipc=host, --uts=host, --userns=host, --cgroupns=host)
		if name == "--pid" || name == "--ipc" || name == "--uts" || name == "--userns" || name == "--cgroupns" {
			flagVal := val
			step := 1
			if !hasEq && i+1 < len(args) {
				flagVal = args[i+1]
				step = 2
			}
			if strings.EqualFold(flagVal, "host") {
				consumed := arg
				if step == 2 {
					consumed = arg + " " + flagVal
				}
				if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
					return nil, stripped, err
				}
				i += step
				continue
			}
		}

		// 4. Strip dangerous --security-opt (seccomp=unconfined, apparmor=unconfined, label=disable, no-new-privileges=false)
		if name == "--security-opt" {
			flagVal := val
			step := 1
			if !hasEq && i+1 < len(args) {
				flagVal = args[i+1]
				step = 2
			}
			lower := strings.ToLower(flagVal)
			if strings.Contains(lower, "unconfined") || strings.Contains(lower, "label=disable") || strings.Contains(lower, "no-new-privileges=false") || strings.Contains(lower, "no-new-privileges:false") {
				consumed := arg
				if step == 2 {
					consumed = arg + " " + flagVal
				}
				if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
					return nil, stripped, err
				}
				i += step
				continue
			}
		}

		// 5. Enforce --network none when !policy.AllowNetwork
		if !policy.AllowNetwork && (subcmd == "run" || subcmd == "create") {
			if name == "--network" || name == "--net" {
				flagVal := val
				step := 1
				if !hasEq && i+1 < len(args) {
					flagVal = args[i+1]
					step = 2
				}
				// Strip any caller-specified network flag since we already injected "--network none"
				if !strings.EqualFold(flagVal, "none") {
					consumed := arg
					if step == 2 {
						consumed = arg + " " + flagVal
					}
					if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
						return nil, stripped, err
					}
				}
				i += step
				continue
			}
			if name == "-p" || name == "--publish" || name == "-P" || name == "--publish-all" {
				consumed := arg
				step := 1
				if (name == "-p" || name == "--publish") && !hasEq && i+1 < len(args) {
					consumed = arg + " " + args[i+1]
					step = 2
				}
				if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
					return nil, stripped, err
				}
				i += step
				continue
			}
		}

		// 6. Sanitize volume/bind mounts (-v, --volume, --mount)
		if name == "-v" || name == "--volume" {
			flagVal := val
			step := 1
			if !hasEq && i+1 < len(args) {
				flagVal = args[i+1]
				step = 2
			}
			if !isVolumeAllowed(flagVal, policy.AllowedMounts) {
				consumed := arg
				if step == 2 {
					consumed = arg + " " + flagVal
				}
				if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
					return nil, stripped, err
				}
				i += step
				continue
			}
		}

		if name == "--mount" {
			flagVal := val
			step := 1
			if !hasEq && i+1 < len(args) {
				flagVal = args[i+1]
				step = 2
			}
			if !isMountAllowed(flagVal, policy.AllowedMounts) {
				consumed := arg
				if step == 2 {
					consumed = arg + " " + flagVal
				}
				if err := recordStripped(&stripped, consumed, policy.StrictReject); err != nil {
					return nil, stripped, err
				}
				i += step
				continue
			}
		}

		// Keep safe flag (and its value if it takes one)
		out = append(out, arg)
		if !hasEq && valueFlags[name] && i+1 < len(args) {
			i++
			out = append(out, args[i])
		}
		i++
	}

	_ = networkInjected
	return out, stripped, nil
}

func recordStripped(stripped *[]string, flag string, strict bool) error {
	*stripped = append(*stripped, flag)
	if strict {
		return fmt.Errorf("%w: %s", ErrDangerousDockerFlag, flag)
	}
	return nil
}

func isSocketOrSensitiveHostPath(src string) bool {
	lower := strings.ToLower(filepath.ToSlash(filepath.Clean(src)))
	if strings.Contains(lower, "docker.sock") ||
		strings.Contains(lower, "podman.sock") ||
		strings.Contains(lower, "containerd.sock") ||
		lower == "/var/run" ||
		strings.HasPrefix(lower, "/var/run/") ||
		lower == "/run" ||
		strings.HasPrefix(lower, "/run/") {
		return true
	}
	return false
}

func isVolumeAllowed(spec string, allowedMounts []string) bool {
	// Parse host:container[:opts]
	src, _, hasColon := strings.Cut(spec, ":")
	if !hasColon {
		// Anonymous container volume (e.g., -v /data)
		return true
	}

	if isSocketOrSensitiveHostPath(src) {
		return false
	}

	// Named docker volume (no slashes, not "." or "~") does not bind a host path.
	if !strings.Contains(src, "/") && !strings.HasPrefix(src, ".") && !strings.HasPrefix(src, "~") {
		return true
	}

	return isPathInAllowedMounts(src, allowedMounts)
}

func isMountAllowed(spec string, allowedMounts []string) bool {
	var mountType, src string
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "type":
			mountType = strings.ToLower(v)
		case "source", "src":
			src = v
		}
	}

	if isSocketOrSensitiveHostPath(src) {
		return false
	}

	if mountType == "bind" || strings.HasPrefix(src, "/") || strings.HasPrefix(src, ".") || strings.HasPrefix(src, "~") {
		if src == "" {
			return false
		}
		return isPathInAllowedMounts(src, allowedMounts)
	}

	return true
}

func isPathInAllowedMounts(src string, allowedMounts []string) bool {
	if len(allowedMounts) == 0 {
		return false
	}
	cleanSrc, err := filepath.Abs(src)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(cleanSrc); err == nil {
		cleanSrc = resolved
	}

	for _, allowed := range allowedMounts {
		cleanAllowed, err := filepath.Abs(allowed)
		if err != nil {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(cleanAllowed); err == nil {
			cleanAllowed = resolved
		}
		rel, err := filepath.Rel(cleanAllowed, cleanSrc)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return true
		}
	}
	return false
}
