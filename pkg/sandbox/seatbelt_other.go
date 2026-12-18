//go:build !darwin || !cgo

package sandbox

import "errors"

type ProfileOptions struct {
	WorkspaceDir string
	DeniedPaths  []string
}

func GenerateProfile(opts ProfileOptions) string {
	return ""
}

func ApplySeatbelt(profile string) error {
	return errors.New("in-process Seatbelt sandboxing is only supported on macOS (Darwin) with Cgo enabled")
}
