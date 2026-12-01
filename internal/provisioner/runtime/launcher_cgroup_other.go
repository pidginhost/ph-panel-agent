//go:build !linux

package runtime

import (
	"fmt"
	"os/exec"
)

func configureProcessCgroup(_ *exec.Cmd, cgroupDir string) (func() error, error) {
	if cgroupDir != "" {
		return nil, fmt.Errorf("process cgroup placement is unsupported on this platform")
	}
	return func() error { return nil }, nil
}
