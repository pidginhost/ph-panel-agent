//go:build linux

package runtime

import (
	"errors"

	"golang.org/x/sys/unix"
)

// PR_SCHED_CORE and the sub-commands it takes, from <linux/prctl.h>
// (kernel >= 5.14, CONFIG_SCHED_CORE). x/sys/unix does not export them.
const (
	prSchedCore            = 62
	prSchedCoreGet         = 0
	prSchedCoreScopeThread = 0
)

// CoreSchedulingSupported reports whether this host can run nsjail's
// core-scheduling mode, so tenant threads never share an SMT sibling with
// another tenant's.
//
// The probe reads its own core-scheduling cookie. PR_SCHED_CORE_GET copies
// that cookie out through the fifth prctl argument; passing a null pointer
// keeps the probe free of unsafe pointer arithmetic and still separates the
// three cases cleanly, because the kernel validates the option before it
// touches the pointer:
//
//	EFAULT  the call is implemented and reached the copy-out — supported
//	EINVAL  the kernel does not know PR_SCHED_CORE — too old, or built
//	        without CONFIG_SCHED_CORE
//	ENODEV  no SMT on this machine, so core scheduling does nothing and
//	        nsjail's own PR_SCHED_CORE_CREATE would fail the same way
func CoreSchedulingSupported() bool {
	err := unix.Prctl(prSchedCore, prSchedCoreGet, 0, prSchedCoreScopeThread, 0)
	return coreSchedulingSupportedFromError(err)
}

func coreSchedulingSupportedFromError(err error) bool {
	return errors.Is(err, unix.EFAULT)
}
