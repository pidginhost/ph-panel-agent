//go:build linux

package runtime

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"golang.org/x/sys/unix"
)

func TestCoreSchedulingSupportedFromError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "copy out reached", err: unix.EFAULT, want: true},
		{name: "wrapped copy out reached", err: errors.Join(errors.New("prctl"), unix.EFAULT), want: true},
		{name: "unsupported command", err: unix.EINVAL, want: false},
		{name: "SMT unavailable", err: unix.ENODEV, want: false},
		{name: "permission denied", err: unix.EPERM, want: false},
		{name: "syscall filtered", err: unix.ENOSYS, want: false},
		{name: "unexpected success", err: nil, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, coreSchedulingSupportedFromError(tt.err))
		})
	}
}
