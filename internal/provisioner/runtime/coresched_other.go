//go:build !linux

package runtime

// CoreSchedulingSupported is always false off Linux: core scheduling is a
// Linux prctl, and the dev-platform launcher does not jail anything.
func CoreSchedulingSupported() bool { return false }
