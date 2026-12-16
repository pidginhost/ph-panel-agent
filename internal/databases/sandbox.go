package databases

import (
	"context"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// mariadbClientArgs prefixes args with --sandbox when the installed mariadb
// client offers it. Sandbox mode refuses the client commands that reach a
// shell or the filesystem (`system`, `\!`, `source`, `tee`, `pager`), which
// the client otherwise runs from tenant SQL, including SQL given with -e.
// The uid drop and the tenant cgroup already confine such a command; this
// keeps tenant SQL from starting one at all. MariaDB added the option in
// 10.5.25, 10.6.18, 10.11.8 and 11.4.2, and an older client rejects unknown
// options, so the client is asked first: Ubuntu 24.04's release pocket
// still ships 10.11.7.
func mariadbClientArgs(ctx context.Context, args ...string) []string {
	// --no-defaults keeps the probe from reading the agent's option files.
	out, _, err := tenantcmd.RunBufferedEnvLimit(ctx, sqlCommandTimeout, tenantcmd.DatabaseEnv(),
		sqlCommandErrorLimitBytes, sqlCommandErrorLimitBytes, "mariadb", "--no-defaults", "--help")
	if err != nil {
		return args
	}
	var options []string
	if mariadbHelpOffersSandbox(out) {
		options = append(options, "--sandbox")
	}
	// Suppress the statement at the source. A large echo can exhaust
	// the stderr limit before the client prints the server diagnostic.
	if mariadbHelpOffers(out, "--print-query-on-error") {
		options = append(options, "--skip-print-query-on-error")
	}
	return append(options, args...)
}

// mariadbHelpOffersSandbox reports whether `mariadb --help` lists the
// --sandbox option, as opposed to mentioning sandbox mode in another
// option's description.
func mariadbHelpOffersSandbox(help string) bool {
	return mariadbHelpOffers(help, "--sandbox")
}

func mariadbHelpOffers(help, option string) bool {
	for line := range strings.Lines(help) {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == option {
			return true
		}
	}
	return false
}
