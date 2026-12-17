package backup

import (
	"context"
	"io"

	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// WithDatabaseClientsForTest replaces how the runner resolves the tenant's
// system account and how it launches a database client, so a test can name an
// account without one existing and record every client launch. A nil argument
// keeps the production behaviour for that half.
func (r *Runner) WithDatabaseClientsForTest(
	credential func(username string) (*tenantcmd.Credential, error),
	run func(ctx context.Context, spec tenantcmd.Spec, command string, args ...string) (string, string, error),
) *Runner {
	if credential != nil {
		r.credential = credential
	}
	if run != nil {
		r.runClient = run
	}
	return r
}

// WithHomeRestorerForTest replaces how the runner hands a restored home to
// the tenant, so a test can inspect the archive and the account it runs as.
func (r *Runner) WithHomeRestorerForTest(restore func(ctx context.Context, cred *tenantcmd.Credential, homeDir string, archive io.Reader) error) *Runner {
	r.restoreHome = restore
	return r
}

// WithHomeCheckerForTest replaces the tenant worker's live home preflight.
func (r *Runner) WithHomeCheckerForTest(check func(context.Context, *tenantcmd.Credential, string) error) *Runner {
	r.checkHome = check
	return r
}

// WithStageFreeBytesForTest replaces how the runner measures free space on
// the restore stage.
func (r *Runner) WithStageFreeBytesForTest(free func(dir string) (uint64, error)) *Runner {
	r.stageFree = free
	return r
}

// WithSourceViewForTest sets the executable restic backup runs through to
// read the tenant home, and the error that stops it when no view is
// available. An empty executable with a nil error runs restic directly.
func (r *Runner) WithSourceViewForTest(executable string, err error) *Runner {
	r.sourceView, r.sourceViewErr = executable, err
	return r
}
