package iothrottle

// TenantIO holds a tenant's accumulated logical I/O byte counters as reported
// by the eBPF meter, including descendant cgroups. The counters are monotonic;
// callers compute rates from deltas between reads without adding child totals.
type TenantIO struct {
	ReadBytes  uint64
	WriteBytes uint64
}
