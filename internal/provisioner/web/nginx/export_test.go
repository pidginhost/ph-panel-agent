package nginx

import "testing"

// SetTenantIDCheck lets filesystem tests use the group their process can
// assign. Identity regressions keep the production floor.
func SetTenantIDCheck(p *Provisioner, check func(uid, gid int) error) {
	p.checkIDs = check
}

// SetLegacyHTTP2 pins the HTTP/2 form TLS server blocks render, as
// DetectHTTP2Syntax would for an nginx release, until the test ends.
func SetLegacyHTTP2(t testing.TB, legacy bool) {
	t.Helper()
	prev := legacyHTTP2.Load()
	legacyHTTP2.Store(legacy)
	t.Cleanup(func() { legacyHTTP2.Store(prev) })
}
