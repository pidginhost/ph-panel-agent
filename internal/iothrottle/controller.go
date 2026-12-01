// Package iothrottle is the filesystem-independent soft per-tenant I/O
// control. It measures per-tenant logical I/O with an eBPF meter and, when a
// tenant exceeds its budget, slows it by duty-cycling the tenant cgroup with
// the cgroup v2 freezer. It is the interim control for ZFS, where cgroup
// io.max cannot throttle disk I/O (I/O is buffered in the ARC and issued by
// kernel threads outside the tenant cgroup). See
// docs/design/w2-soft-io-throttle.md.
//
// This is a soft, reactive control: coarse, latency-bursty, leaky on write
// bursts, and measured in logical (syscall-layer) bytes rather than physical
// disk I/O. It is not a hard guarantee; hard per-tenant caps on ZFS need a
// per-tenant block device (zvol or loopback image), tracked separately.
package iothrottle

import "time"

// freezeDuration computes how long to freeze a tenant cgroup during the next
// window, given the tenant's observed logical I/O rate and its budget.
//
// The model is duty-cycling: to pull an observed rate of `observed` down
// toward `budget`, the tenant must run for only budget/observed of the window,
// i.e. be frozen for 1 - budget/observed of it. The result is clamped to
// maxFraction of the window and to maxFreeze so a tenant is slowed, never
// starved to a halt.
//
// Returns 0 (no freeze) when the tenant is within budget, when budgetBPS is 0
// (0 means "unlimited", matching the resource-limit convention), or when the
// window is non-positive.
func freezeDuration(observedBPS, budgetBPS uint64, window time.Duration, maxFraction float64, maxFreeze time.Duration) time.Duration {
	if budgetBPS == 0 || window <= 0 || observedBPS <= budgetBPS {
		return 0
	}
	// budget/observed is in (0,1) because observed > budget > 0 here.
	frac := 1 - float64(budgetBPS)/float64(observedBPS)
	if frac > maxFraction {
		frac = maxFraction
	}
	if frac <= 0 {
		return 0
	}
	d := time.Duration(float64(window) * frac)
	if maxFreeze > 0 && d > maxFreeze {
		d = maxFreeze
	}
	return d
}
