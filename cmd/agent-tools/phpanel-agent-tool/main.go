// phpanel-agent-tool is the operator-facing entry point for one-off
// agent maintenance commands. It is shipped alongside the
// `phpanel-agent` daemon binary and dispatches to per-task
// subcommands.
//
// Available subcommands (Phase 6.1):
//
//	rotate-dovecot-master   Regenerate the Dovecot master credential
//	                        for the phpanel webmail draft IMAP path.
//	remove-dovecot-master   Delete the rendered master-users file and
//	                        the conf.d snippet, then reload Dovecot.
//	unblock-maildir-migrating
//	                        Merge leftover per-mailbox Maildir.migrating
//	                        trees after operator review.
//	restore-state           Restore the state database from a snapshot.
//	reset-state-key         Discard the secrets sealed under a data key
//	                        lost with a replaced agent key and create a
//	                        new state key.
//
// All subcommands accept `--config /etc/phpanel/agent.yaml`
// (defaults to that path) so the tool reads the same state-store
// path and key file as the running daemon.
//
// Operational guarantees:
//
//   - Stdout, stderr, and the structured audit log never include
//     master credential material.
//   - Each invocation appends one JSON line to
//     /var/log/phpanel-agent/agent-tool-audit.log so an operator can
//     reconstruct who ran what and when.
//   - Exit codes: 0 on success, 1 on validation failure, 2 on
//     execution failure. Validation failures (unknown --user value,
//     missing config, etc.) are stable and scriptable.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/agenttools/maildirunblock"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	defaultConfigPath = "/etc/phpanel/agent.yaml"
	defaultAuditPath  = "/var/log/phpanel-agent/agent-tool-audit.log"

	// expectedMasterUser is the only --user value accepted by the
	// rotate/remove commands today. Pinning it rejects fat-finger
	// typos that would otherwise touch the wrong master entry.
	expectedMasterUser = "phpanel-webmail"
)

const (
	exitOK            = 0
	exitValidationErr = 1
	exitRuntimeErr    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is split out so unit tests can call it with synthetic args
// and capture stdout/stderr.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage())
		return exitValidationErr
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "rotate-dovecot-master":
		return runRotate(rest, stdout, stderr)
	case "remove-dovecot-master":
		return runRemove(rest, stdout, stderr)
	case "unblock-maildir-migrating":
		return maildirunblock.Run(rest, stdout, stderr)
	case "restore-state":
		return runRestoreState(rest, os.Stdin, stdout, stderr)
	case "reset-state-key":
		return runResetStateKey(rest, stdout, stderr)
	case "check-rollback":
		return runCheckRollback(rest, stderr)
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, usage())
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n%s\n", sub, usage())
		return exitValidationErr
	}
}

func usage() string {
	return `phpanel-agent-tool <subcommand> [flags]

Subcommands:
  rotate-dovecot-master   Regenerate the Dovecot master credential.
  remove-dovecot-master   Delete the master-user files and reload Dovecot.
  unblock-maildir-migrating
                           Merge leftover per-mailbox Maildir.migrating trees.
  restore-state           Restore the agent state DB from a snapshot (agent must be stopped).
  reset-state-key         Discard secrets sealed under a data key lost with a replaced
                          agent key and create a new state key (agent must be stopped).
  check-rollback          Exit 0 when the previous agent binary may be restored: not when it
                          is too old for the DNS cluster state or node profile.

Flags for rotate/remove:
  --user      Master user name (must be "phpanel-webmail").
  --config    Path to agent.yaml (default /etc/phpanel/agent.yaml).
  --audit-log Path to append the audit line (default /var/log/phpanel-agent/agent-tool-audit.log).

Flags for restore-state:
  --from      Path to the state snapshot to restore (required).
  --config    Path to agent.yaml (default /etc/phpanel/agent.yaml).
  --audit-log Path to append the audit line (default /var/log/phpanel-agent/agent-tool-audit.log).
  --yes       Skip the interactive confirmation prompt.

Flags for reset-state-key:
  --discard-secrets  Required. Confirms that the sealed secrets are discarded.
  --config    Path to agent.yaml (default /etc/phpanel/agent.yaml).
  --audit-log Path to append the audit line (default /var/log/phpanel-agent/agent-tool-audit.log).

Flags for check-rollback:
  --binary    Path to the previous agent binary (required).
  --config    Path to agent.yaml (default /etc/phpanel/agent.yaml).

Run phpanel-agent-tool <subcommand> --help for subcommand-specific flags.
`
}

func runRotate(args []string, stdout, stderr io.Writer) int {
	user, configPath, auditPath, err := parseFlags("rotate-dovecot-master", args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitValidationErr
	}
	if user != expectedMasterUser {
		fmt.Fprintf(stderr, "rotate-dovecot-master: --user must be %q\n", expectedMasterUser)
		if err := writeAudit(auditPath, "rotate-dovecot-master", auditUser(user), "rejected", "unsupported --user value"); err != nil {
			fmt.Fprintf(stderr, "rotate-dovecot-master: audit log: %s\n", redactError(err))
			return exitRuntimeErr
		}
		return exitValidationErr
	}
	if err := ensureAuditLogWritable(auditPath); err != nil {
		fmt.Fprintf(stderr, "rotate-dovecot-master: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	prov, err := newProvisioner(configPath)
	if err != nil {
		message := redactError(err)
		fmt.Fprintf(stderr, "rotate-dovecot-master: %s\n", message)
		if auditErr := writeAudit(auditPath, "rotate-dovecot-master", auditUser(user), "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "rotate-dovecot-master: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}
	if err := prov.RotateMaster(context.Background()); err != nil {
		message := redactError(err)
		fmt.Fprintf(stderr, "rotate-dovecot-master: %s\n", message)
		if auditErr := writeAudit(auditPath, "rotate-dovecot-master", auditUser(user), "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "rotate-dovecot-master: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}
	if err := writeAudit(auditPath, "rotate-dovecot-master", auditUser(user), "ok", "rotated"); err != nil {
		fmt.Fprintf(stderr, "rotate-dovecot-master: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	fmt.Fprintln(stdout, "rotated dovecot master credential for phpanel-webmail")
	return exitOK
}

func runRemove(args []string, stdout, stderr io.Writer) int {
	user, configPath, auditPath, err := parseFlags("remove-dovecot-master", args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitValidationErr
	}
	if user != expectedMasterUser {
		fmt.Fprintf(stderr, "remove-dovecot-master: --user must be %q\n", expectedMasterUser)
		if err := writeAudit(auditPath, "remove-dovecot-master", auditUser(user), "rejected", "unsupported --user value"); err != nil {
			fmt.Fprintf(stderr, "remove-dovecot-master: audit log: %s\n", redactError(err))
			return exitRuntimeErr
		}
		return exitValidationErr
	}
	if err := ensureAuditLogWritable(auditPath); err != nil {
		fmt.Fprintf(stderr, "remove-dovecot-master: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	prov, err := newProvisioner(configPath)
	if err != nil {
		message := redactError(err)
		fmt.Fprintf(stderr, "remove-dovecot-master: %s\n", message)
		if auditErr := writeAudit(auditPath, "remove-dovecot-master", auditUser(user), "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "remove-dovecot-master: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}
	if err := prov.RemoveMaster(context.Background()); err != nil {
		message := redactError(err)
		fmt.Fprintf(stderr, "remove-dovecot-master: %s\n", message)
		if auditErr := writeAudit(auditPath, "remove-dovecot-master", auditUser(user), "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "remove-dovecot-master: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}
	if err := writeAudit(auditPath, "remove-dovecot-master", auditUser(user), "ok", "removed"); err != nil {
		fmt.Fprintf(stderr, "remove-dovecot-master: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	fmt.Fprintln(stdout, "removed dovecot master credential files for phpanel-webmail")
	return exitOK
}

// runRestoreState replaces the agent state DB with a snapshot. It is an
// offline operation: state.RestoreFile refuses to run while the agent
// holds the bbolt lock. Unless --yes is passed, the operator must type
// "yes" at the prompt, since the restore overwrites live state.
func runRestoreState(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore-state", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fromFlag := fs.String("from", "", "path to the state snapshot to restore")
	configFlag := fs.String("config", defaultConfigPath, "agent config path")
	auditFlag := fs.String("audit-log", defaultAuditPath, "audit log append path")
	yesFlag := fs.Bool("yes", false, "skip the interactive confirmation prompt")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitValidationErr
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "restore-state: unexpected positional argument")
		return exitValidationErr
	}
	if strings.TrimSpace(*fromFlag) == "" {
		fmt.Fprintln(stderr, "restore-state: --from is required")
		return exitValidationErr
	}
	if strings.TrimSpace(*configFlag) == "" {
		fmt.Fprintln(stderr, "restore-state: --config is required")
		return exitValidationErr
	}
	if strings.TrimSpace(*auditFlag) == "" {
		fmt.Fprintln(stderr, "restore-state: --audit-log is required")
		return exitValidationErr
	}

	cfg, err := config.Load(*configFlag)
	if err != nil {
		message := redactError(err)
		fmt.Fprintf(stderr, "restore-state: load config: %s\n", message)
		if auditErr := writeAudit(*auditFlag, "restore-state", "operator", "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "restore-state: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}
	statePath := cfg.State.Path

	fmt.Fprintf(stdout, "About to replace the agent state database.\n  state:    %s\n  snapshot: %s\n"+
		"The agent MUST be stopped. The current state will be preserved at %s.replaced\n",
		statePath, *fromFlag, statePath)

	if !*yesFlag {
		fmt.Fprintf(stdout, "Type 'yes' to continue: ")
		line, readErr := bufio.NewReader(stdin).ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			message := redactError(fmt.Errorf("read confirmation: %w", readErr))
			fmt.Fprintf(stderr, "restore-state: %s\n", message)
			if auditErr := writeAudit(*auditFlag, "restore-state", "operator", "error", message); auditErr != nil {
				fmt.Fprintf(stderr, "restore-state: audit log: %s\n", redactError(auditErr))
			}
			return exitRuntimeErr
		}
		if strings.TrimSpace(line) != "yes" {
			fmt.Fprintln(stderr, "restore-state: aborted")
			if auditErr := writeAudit(*auditFlag, "restore-state", "operator", "rejected", "operator did not confirm"); auditErr != nil {
				fmt.Fprintf(stderr, "restore-state: audit log: %s\n", redactError(auditErr))
				return exitRuntimeErr
			}
			return exitValidationErr
		}
	}

	if err := ensureAuditLogWritable(*auditFlag); err != nil {
		fmt.Fprintf(stderr, "restore-state: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}

	res, err := state.RestoreFile(statePath, *fromFlag)
	if err != nil {
		message := redactError(err)
		fmt.Fprintf(stderr, "restore-state: %s\n", message)
		if auditErr := writeAudit(*auditFlag, "restore-state", "operator", "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "restore-state: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}

	if res.ReplacedPath != "" {
		fmt.Fprintf(stdout, "restored agent state from %s (previous state saved to %s)\n", *fromFlag, res.ReplacedPath)
	} else {
		fmt.Fprintf(stdout, "restored agent state from %s\n", *fromFlag)
	}
	if err := writeAudit(*auditFlag, "restore-state", "operator", "ok", "restored from "+*fromFlag); err != nil {
		fmt.Fprintf(stderr, "restore-state: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	return exitOK
}

// runResetStateKey recovers a node whose data key still had only its legacy
// wrapping when the agent key was replaced (the agent logs "stored data key
// is wrapped by a replaced agent key" and waits before identity setup). The
// secrets sealed under that key cannot be decrypted on this host, so it
// discards exactly those records, creates a new state key and data key, and
// lists what has to be configured again. --discard-secrets is the explicit
// confirmation; the previous database is kept beside the state path.
func runResetStateKey(args []string, stdout, stderr io.Writer) int {
	const action = "reset-state-key"
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFlag := fs.String("config", defaultConfigPath, "agent config path")
	auditFlag := fs.String("audit-log", defaultAuditPath, "audit log append path")
	discardFlag := fs.Bool("discard-secrets", false, "confirm that the secrets sealed under the lost data key are discarded")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitValidationErr
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "reset-state-key: unexpected positional argument")
		return exitValidationErr
	}
	if strings.TrimSpace(*configFlag) == "" {
		fmt.Fprintln(stderr, "reset-state-key: --config is required")
		return exitValidationErr
	}
	if strings.TrimSpace(*auditFlag) == "" {
		fmt.Fprintln(stderr, "reset-state-key: --audit-log is required")
		return exitValidationErr
	}
	if !*discardFlag {
		fmt.Fprintln(stderr, "reset-state-key: --discard-secrets is required. The reset deletes the ACME account, "+
			"backup settings, webmail master credential, DNS cluster state, and shared-database and Redis ACL passwords "+
			"sealed under the lost data key.")
		return exitValidationErr
	}
	if err := ensureAuditLogWritable(*auditFlag); err != nil {
		fmt.Fprintf(stderr, "reset-state-key: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	fail := func(err error) int {
		message := redactError(err)
		fmt.Fprintf(stderr, "reset-state-key: %s\n", message)
		if auditErr := writeAudit(*auditFlag, action, "operator", "error", message); auditErr != nil {
			fmt.Fprintf(stderr, "reset-state-key: audit log: %s\n", redactError(auditErr))
		}
		return exitRuntimeErr
	}

	cfg, err := config.Load(*configFlag)
	if err != nil {
		return fail(fmt.Errorf("load config: %w", err))
	}
	if err := cfg.ValidateStateKeyPath(); err != nil {
		return fail(fmt.Errorf("invalid state key configuration: %w", err))
	}
	var sharedDB, redisACL []string
	var clustered bool
	preserved, err := state.ResetLostDataKey(cfg.State.Path, state.AgentKeyFiles(cfg.State.KeyPath, cfg.CertsDir), func(tx *state.Tx) error {
		var err error
		if clustered, err = dnscluster.HasClusterState(tx); err != nil {
			return err
		}
		for _, discard := range []func(*state.Tx) error{acme.DiscardAccount, backupcfg.Discard, mail.DiscardMasterCredential, dnscluster.DiscardSecrets} {
			if err := discard(tx); err != nil {
				return err
			}
		}
		sharedDB, redisACL, err = apps.DiscardSealedCredentials(tx)
		return err
	})
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(stdout, "Reset the state data key. The previous state database is saved at %s.\n", preserved)
	fmt.Fprintf(stdout, "The new state key is %s; back it up with the state snapshots.\n\n", cfg.State.KeyPath)
	fmt.Fprintln(stdout, "Discarded secrets and what to do next:")
	fmt.Fprintln(stdout, "- Backup settings: open this node's backup settings in the panel and save them again, so the panel pushes the S3 credentials and repository passphrase.")
	fmt.Fprintln(stdout, "- ACME account: nothing to do; the agent registers a new account on its next issuance.")
	fmt.Fprintln(stdout, "- Webmail master credential: nothing to do; the agent creates a new one when it starts.")
	if clustered {
		fmt.Fprintln(stdout, "- DNS cluster state: sealed snapshots were discarded; enrollment and recovery records remain. The node reports blocked, and DNS-01 issuance through local Knot stays refused until the panel sends the cluster snapshot again.")
	} else {
		fmt.Fprintln(stdout, "- DNS cluster state: nothing to do; this node never joined the DNS cluster.")
	}
	if len(sharedDB) > 0 {
		fmt.Fprintf(stdout, "- Shared app databases (tenants %s): the next shared-database app install for a tenant sets a new password on its database user; update that tenant's existing shared-database apps afterwards.\n", strings.Join(sharedDB, ", "))
	}
	if len(redisACL) > 0 {
		fmt.Fprintf(stdout, "- Redis ACL users (tenants %s): the next app install with Redis for a tenant sets a new password and clears its cache; existing apps then lose Redis until you copy the Redis password from the new app's configuration into theirs.\n", strings.Join(redisACL, ", "))
	}
	fmt.Fprintln(stdout, "\nStart the agent: systemctl start phpanel-agent")
	if err := writeAudit(*auditFlag, action, "operator", "ok", "discarded sealed secrets; previous state saved to "+preserved); err != nil {
		fmt.Fprintf(stderr, "reset-state-key: audit log: %s\n", redactError(err))
		return exitRuntimeErr
	}
	return exitOK
}

func parseFlags(subcommand string, args []string, stderr io.Writer) (user, configPath, auditPath string, err error) {
	fs := flag.NewFlagSet(subcommand, flag.ContinueOnError)
	fs.SetOutput(stderr)
	userFlag := fs.String("user", "", "master user name (must be phpanel-webmail)")
	configFlag := fs.String("config", defaultConfigPath, "agent config path")
	auditFlag := fs.String("audit-log", defaultAuditPath, "audit log append path")
	if err := fs.Parse(args); err != nil {
		return "", "", "", err
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected positional argument\n", subcommand)
		return "", "", "", errors.New("unexpected positional argument")
	}
	if *userFlag == "" {
		fmt.Fprintf(stderr, "%s: --user is required\n", subcommand)
		return "", "", "", errors.New("missing --user")
	}
	if strings.TrimSpace(*configFlag) == "" {
		fmt.Fprintf(stderr, "%s: --config is required\n", subcommand)
		return "", "", "", errors.New("missing --config")
	}
	if strings.TrimSpace(*auditFlag) == "" {
		fmt.Fprintf(stderr, "%s: --audit-log is required\n", subcommand)
		return "", "", "", errors.New("missing --audit-log")
	}
	return *userFlag, *configFlag, *auditFlag, nil
}

// newProvisioner wires the MasterCredentialProvisioner against the
// daemon's persistent state store and encryption key. The function
// shares no global state with the running daemon. The daemon must be
// stopped first: bbolt holds an exclusive process-wide file lock.
func newProvisioner(configPath string) (_ *mail.MasterCredentialProvisioner, retErr error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	if err := cfg.ValidateStateKeyPath(); err != nil {
		return nil, fmt.Errorf("invalid state key configuration: %w", err)
	}
	store, err := state.Open(cfg.State.Path)
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, store.Close())
		}
	}()
	enc, err := state.NewEncryptor(store, state.AgentKeyFiles(cfg.State.KeyPath, cfg.CertsDir))
	if err != nil {
		return nil, fmt.Errorf("init encryptor: %w", err)
	}
	plat, err := platform.Detect()
	if err != nil {
		return nil, fmt.Errorf("detect platform: %w", err)
	}
	exec := platform.NewRealExecutor()
	return mail.NewMasterCredentialProvisioner(store, enc, exec, plat)
}

func auditUser(user string) string {
	if user == expectedMasterUser {
		return user
	}
	return "<unsupported>"
}

func ensureAuditLogWritable(auditPath string) error {
	f, err := openAuditLog(auditPath)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", auditPath, err)
	}
	return nil
}

// writeAudit appends a single JSON-line record to auditPath. Callers
// surface failures because credential mutation without an audit trail
// breaks the operator-facing guarantee of this tool.
func writeAudit(auditPath, action, user, result, message string) error {
	f, err := openAuditLog(auditPath)
	if err != nil {
		return err
	}
	rec := map[string]string{
		"ts":      time.Now().UTC().Format(time.RFC3339Nano),
		"action":  action,
		"user":    user,
		"result":  result,
		"message": message,
	}
	enc := json.NewEncoder(f)
	encodeErr := enc.Encode(rec)
	closeErr := f.Close()
	if encodeErr != nil {
		return fmt.Errorf("encode %s: %w", auditPath, encodeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", auditPath, closeErr)
	}
	return nil
}

func openAuditLog(auditPath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(auditPath), err)
	}
	f, err := os.OpenFile(auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640) // #nosec G302 -- audit log readable by ops group
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", auditPath, err)
	}
	return f, nil
}

// redactError returns a representation of err with anything that
// looks like a long base64url token replaced by `<redacted>`. The
// dovecot_master code paths never embed credentials in error
// strings, but a defence-in-depth scrub protects against a future
// regression in a transitive dependency. The scan walks the entire
// message looking for runs of base64url-alphabet characters of
// length >= 40, regardless of whether they sit alone, after `=`,
// inside parentheses, or quoted.
func redactError(err error) string {
	if err == nil {
		return ""
	}
	return redactBase64Runs(err.Error())
}

func redactBase64Runs(msg string) string {
	var b strings.Builder
	b.Grow(len(msg))
	i := 0
	for i < len(msg) {
		j := i
		for j < len(msg) && isBase64URLByte(msg[j]) {
			j++
		}
		if j-i >= 40 {
			b.WriteString("<redacted>")
		} else {
			b.WriteString(msg[i:j])
		}
		if j < len(msg) {
			b.WriteByte(msg[j])
			j++
		}
		i = j
	}
	return b.String()
}

func isBase64URLByte(c byte) bool {
	return (c >= '0' && c <= '9') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		c == '-' || c == '_'
}
