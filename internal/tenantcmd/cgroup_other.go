//go:build !linux

package tenantcmd

import (
	"errors"
	"os/exec"
)

// commandCgroup exists only on Linux; placeInCgroup never returns one here.
type commandCgroup struct{}

func placeInCgroup(_ *exec.Cmd, tenantDir string) (*commandCgroup, error) {
	if tenantDir != "" {
		return nil, errors.New("tenant command cgroups require Linux")
	}
	return nil, nil
}

func (*commandCgroup) kill() error    { return nil }
func (*commandCgroup) release() error { return nil }

// SweepCommandCgroups has nothing to sweep without Linux cgroups.
func SweepCommandCgroups(base string) error {
	if base != "" {
		return errors.New("tenant command cgroups require Linux")
	}
	return nil
}
