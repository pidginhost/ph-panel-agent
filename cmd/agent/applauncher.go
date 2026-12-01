package main

// appLauncher implements apps.Launcher by running the operator-authored setup
// script as the tenant user via sudo + /bin/sh.
//
// Security invariants:
//   - Script contents are written to a temp file (not passed on argv) so the
//     manifest text never appears in process listings.
//   - Input values, DB credentials, and other secrets reach the script ONLY as
//     environment variables. Their values never appear in argv.
//   - sudo --preserve-env=<names> forwards only the variable NAMES on argv;
//     the VALUES ride in the process environment set via cmd.Env.
//   - Working directory is set by a leading `cd "$DOCROOT"` in the script,
//     reading the DOCROOT env var (always exported by apps.Context.EnvVars).
//     This keeps the cwd path value out of argv entirely.

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// appSetupTimeout caps the total wall time a manifest setup script may run.
// Mirror wordpressWPCLITimeout in internal/apps/wordpress.go.
const appSetupTimeout = 10 * time.Minute

// appSetupOutputLimit caps the bytes captured from each of stdout and stderr
// of the tenant setup script. Prevents memory-DoS and keeps setup output from
// forwarding secrets embedded in a misbehaving script's own prints.
// 64 KiB is enough for diagnostic output; the process timeout is the binding
// wall-clock constraint.
const appSetupOutputLimit = 64 * 1024

// appLauncher runs an operator-authored setup script as the named tenant user.
// It is the production implementation of apps.Launcher; tests inject a fake.
type appLauncher struct{}

// RunScript writes script to a temp file, then executes:
//
//	sudo --preserve-env=<names> -u <tenant> -- /bin/sh <tempfile>
//
// The child environment is set to env (replaces the parent env so no ambient
// agent secrets leak into the child). sudo's --preserve-env flag receives only
// the variable NAMES extracted from env; the values travel via the process
// environment (cmd.Env), never via argv.  Working directory is established by
// a `cd "$DOCROOT"` line prepended to the script, which reads the DOCROOT
// variable that apps.Context.EnvVars always exports. The cwd parameter
// satisfies the apps.Launcher interface; the engine passes c.Docroot.
func (appLauncher) RunScript(ctx context.Context, tenant tenantcmd.Tenant, _ /*cwd*/ string, script string, env []string) (string, error) {
	// Write the script to a temp file so its content stays out of argv.
	tmp, err := os.CreateTemp("", "phpanel-appsetup-*.sh")
	if err != nil {
		return "", fmt.Errorf("app launcher: create temp script: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	// Prepend `cd "$DOCROOT"` so the script runs in the tenant docroot.
	// Reads the DOCROOT env var (always present in env from EnvVars), keeping
	// the path value out of argv.
	scriptWithCd := "cd \"$DOCROOT\" || exit 1\n" + script
	if _, err := tmp.WriteString(scriptWithCd); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("app launcher: write temp script: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("app launcher: close temp script: %w", err)
	}

	// Chmod to 0644 so the tenant user can read it via sudo.
	if err := os.Chmod(tmp.Name(), 0644); err != nil { // #nosec G302 -- operator-authored setup script, no secrets; tenant /bin/sh must read it
		return "", fmt.Errorf("app launcher: chmod setup script: %w", err)
	}

	// RunAsTenant hands sudo only env (no ambient agent secrets) and puts
	// just the variable names on --preserve-env, so the values reach the
	// tenant shell without appearing in argv. Output is capped at
	// appSetupOutputLimit bytes per stream to prevent memory-DoS and avoid
	// forwarding secrets that a misbehaving script might print.
	stdout, stderr, err := tenantcmd.RunAsTenant(ctx, tenant, tenantcmd.Spec{
		Timeout:     appSetupTimeout,
		Env:         env,
		StdoutLimit: appSetupOutputLimit,
		StderrLimit: appSetupOutputLimit,
	}, "/bin/sh", tmp.Name())
	combined := stdout
	if stderr != "" {
		if combined != "" {
			combined += "\n"
		}
		combined += stderr
	}
	if err != nil {
		return "", fmt.Errorf("app launcher: run script: %w (%s)", err, tenantcmd.ExitOutput(combined))
	}
	return combined, nil
}
