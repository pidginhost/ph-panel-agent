// Package cgexec holds the unit-testable logic for the phpanel-cgexec root
// trampoline: argument parsing, request validation, and the privileged
// sequence (Run) driven through the System interface. cmd/cgexec/main.go only
// wires the real syscalls, so the untested surface is minimal.
//
// Command contract (MUST match the cron renderer):
//
//	phpanel-cgexec <cgroup.procs> <username> -- <command...>
//
// The cron line renders the entire tenant command as a SINGLE argument after
// "--". Parse therefore collects Command = args[3:]; in normal operation that
// is a one-element slice whose sole entry is the opaque, operator-curated and
// already shell-quoted command string. main.go runs it via
// `bash -c <strings.Join(Command, " ")>` (a single-element slice joins to
// itself). cgexec does not re-quote or interpret the command beyond handing
// it to bash -c.
package cgexec

import (
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// usernameRE mirrors the agent's existing tenant username rule
// (internal/provisioner/cron/manager.go: usernameRE). The literal is copied
// deliberately rather than importing the unexported variable, so this
// security-critical boundary owns its own validated charset and cannot be
// loosened by a change elsewhere without updating this package's tests.
var usernameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)

// Request is the parsed, not-yet-validated invocation of phpanel-cgexec.
type Request struct {
	// ProcsPath is the cgroup.procs file this process writes its PID into.
	ProcsPath string
	// Username is the tenant whose privileges the command runs under.
	Username string
	// Command is the command to execute. Per the contract above this is the
	// command split on argv after "--"; main.go re-joins it for `bash -c`.
	Command []string
}

// Parse turns the program arguments (os.Args[1:]) into a Request. It performs
// only structural checks; semantic validation is Validate's job. The expected
// layout is [procsPath, username, "--", command...].
func Parse(args []string) (Request, error) {
	if len(args) < 4 || args[2] != "--" {
		return Request{}, fmt.Errorf("usage: phpanel-cgexec <cgroup.procs> <username> -- <command...>")
	}
	cmd := args[3:]
	if len(cmd) == 0 {
		return Request{}, fmt.Errorf("empty command")
	}
	return Request{ProcsPath: args[0], Username: args[1], Command: cmd}, nil
}

// Validate enforces the security invariants before any privileged action is
// taken in main.go:
//
//   - The username must match the agent's tenant username charset and must
//     not be a reserved system account name (platform.ValidateUsername).
//     This is the only tenant-influenced value that reaches user.Lookup; Run
//     then refuses any account whose ids are below the tenant floor.
//   - The cgroup.procs path must be EXACTLY the tenant's own file under
//     cgroupBase, compared after filepath.Clean. This is an exact-string
//     match (not a prefix match) so a tampered cron line cannot redirect the
//     root PID-write at an arbitrary file (e.g. /etc/passwd) or at another
//     tenant's cgroup, and path traversal (".." segments) is neutralised by
//     Clean before the comparison.
func Validate(req Request, cgroupBase string) error {
	if !usernameRE.MatchString(req.Username) {
		return fmt.Errorf("invalid username %q", req.Username)
	}
	if err := platform.ValidateUsername(req.Username); err != nil {
		return err
	}
	want := filepath.Join(cgroupBase, "tenant-"+req.Username, "cgroup.procs")
	if got := filepath.Clean(req.ProcsPath); got != want {
		return fmt.Errorf("cgroup path %q does not match expected %q", got, want)
	}
	return nil
}
