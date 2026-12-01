package system

// ChownTarget exposes chownTarget to the external test package.
var ChownTarget = chownTarget

// SetTenantIDCheck replaces the tenant id floor. Only tests whose subject is
// not the floor use it, to admit the unprivileged test process's own ids.
func SetTenantIDCheck(p *Provisioner, check func(uid, gid int) error) {
	p.checkIDs = check
}
