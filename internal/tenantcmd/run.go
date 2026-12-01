package tenantcmd

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// Spec configures one tenant subprocess. It replaces the older Run* family for
// callers that act on tenant-authored input, because those need a credential
// and the family had already grown five positional variants.
type Spec struct {
	// Timeout kills the command even when the parent context has no deadline,
	// which an RPC context often does not.
	Timeout time.Duration
	// Env replaces the child environment. Empty leaves the agent's own.
	Env []string
	// Stdin is streamed to the child. Nil gives it no input.
	Stdin io.Reader
	// Stdout, when set, receives the child's standard output in place of the
	// returned string, and StdoutLimit does not apply to it. An *os.File is
	// handed to the child as its descriptor, which is how a dump lands in a
	// root-only directory the dropped child could not open by name.
	Stdout io.Writer
	// StdoutLimit and StderrLimit fail the command once either captured
	// stream passes its ceiling. Non-positive means unlimited.
	StdoutLimit int64
	StderrLimit int64
	// Credential is the account to run as. A root agent must supply one; an
	// unprivileged agent has nothing to drop and may leave it nil.
	Credential *Credential
}

// Run executes command under spec and returns its captured output. A root
// agent runs it as spec.Credential; see procCredential for why a missing one
// is refused rather than run privileged.
func Run(ctx context.Context, spec Spec, command string, args ...string) (stdout, stderr string, err error) {
	cred, err := procCredential(spec.Credential, os.Geteuid(), platform.CheckTenantIDs)
	if err != nil {
		return "", "", err
	}

	cmdCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	if spec.Env != nil {
		cmd.Env = spec.Env
	}
	cmd.Stdin = spec.Stdin
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	tenantDir := ""
	if spec.Credential != nil {
		tenantDir = spec.Credential.cgroupDir
	}
	cgroup, err := placeInCgroup(cmd, tenantDir)
	if err != nil {
		return "", "", err
	}
	if cgroup == nil {
		return runCommand(cmdCtx, cancel, spec.Timeout, cmd, command, spec.Stdout, spec.StdoutLimit, spec.StderrLimit, nil)
	}
	stdout, stderr, err = runCommand(cmdCtx, cancel, spec.Timeout, cmd, command, spec.Stdout, spec.StdoutLimit, spec.StderrLimit, cgroup.kill)
	if cleanupErr := cgroup.release(); cleanupErr != nil {
		return stdout, stderr, errors.Join(err, cleanupErr)
	}
	return stdout, stderr, err
}
