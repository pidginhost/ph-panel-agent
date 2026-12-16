package db

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// errNoStdinExecutor refuses SQL that would otherwise have to go on argv.
var errNoStdinExecutor = errors.New("executor cannot pass SQL on standard input")

// SQL that can carry a password goes to the client on standard input,
// because every local user can read argv through /proc. Its failures keep
// only the error code the client prints: the message can quote the
// statement. MariaDB 11 echoes the failing statement before its
// "ERROR 1396 (HY000) at line 1: ..." line; psql with VERBOSITY=sqlstate
// prints "ERROR:  42710" alone.
var (
	mariadbErrorCodeRe  = regexp.MustCompile(`^ERROR \d{4,5} \([0-9A-Z]{5}\)`)
	mariadbDiagnosticRe = regexp.MustCompile(`^(?:ERROR[ :]|(?:mariadb-dump|mysqldump): (?:Got error|Error|Couldn't)|Couldn't execute )`)
	psqlErrorCodeRe     = regexp.MustCompile(`(?m)^(?:psql:\S+ )?(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5})$`)
)

// mariadbDiagnostic selects a diagnostic after the last complete echo.
// SQL can itself span lines that look like errors. An interrupted client
// may have printed only the opening separator.
func mariadbDiagnostic(stderr string) string {
	var diagnostic string
	inEcho := false
	seenSeparator := false
	for line := range strings.Lines(stderr) {
		rest := stderr[len(line):]
		if strings.TrimRight(line, "\r\n") == "--------------" {
			// A blank line follows the client's closing separator.
			// Use it to resync if SQL contained a separator of its own.
			blank := strings.HasPrefix(rest, "\n") || strings.HasPrefix(rest, "\r\n")
			inEcho = !inEcho && (!seenSeparator || !blank)
			seenSeparator = true
			diagnostic = ""
		} else if !inEcho && diagnostic == "" && mariadbDiagnosticRe.MatchString(line) {
			diagnostic = stderr
		}
		stderr = rest
	}
	if diagnostic == "" {
		return "client error"
	}
	return strings.TrimSpace(diagnostic)
}

// MariaDBClientMessage keeps the server message only for the tenant who
// wrote the SQL. Both clients can also quote SQL inline without separators.
func MariaDBClientMessage(stderr string) string {
	message := mariadbDiagnostic(stderr)
	if strings.HasPrefix(message, "ERROR") {
		// The client appends the input up to the first NUL on binary input.
		if strings.Contains(message, "ASCII '\\0' appeared in the statement") {
			message, _, _ = strings.Cut(message, " Query: '")
		}
	} else if first, _, _ := strings.Cut(message, "\n"); strings.Contains(first, "Couldn't execute ") {
		message = mariadbDumpMessage(message)
	}
	return strings.ToValidUTF8(message, "\uFFFD")
}

// mariadb-dump prints Couldn't execute '<query>': <message> (<code>).
// The query can contain quotes and newlines in identifiers.
func mariadbDumpMessage(message string) string {
	end := "': "
	if strings.Contains(message, "Couldn't execute async query '") {
		end = "' ("
		message = strings.TrimSuffix(message, ")")
	}
	i := strings.LastIndex(message, end)
	if i < 0 || i+len(end) == len(message) {
		return "client error"
	}
	return message[i+len(end):]
}

// MariaDBErrorCode returns only a bounded server code. Ignore any statement
// echoed between separators, including lines that resemble diagnostics.
func MariaDBErrorCode(stderr string) string {
	if code := mariadbErrorCodeRe.FindString(mariadbDiagnostic(stderr)); code != "" {
		return code
	}
	return "client error"
}

// ErrReplicaSkip is returned by an engine method when the node is a
// streaming replica and the DDL must not run locally. The leader applies
// the DDL and replication carries it to the replica, so this is a normal,
// non-fatal outcome: the Provisioner treats it as a skip (no Changed
// increment, no failure) rather than an error.
var ErrReplicaSkip = errors.New("db: node is a replica, DDL deferred to replication")

type Engine interface {
	// SyncDatabase and SyncDatabaseUser report whether they changed
	// anything on the server. The reconciler re-applies desired state on
	// every tick and reads a non-zero Changed as drift it corrected, so
	// an engine that always answered true would make a converged node
	// emit a drift event forever. The DDL itself stays idempotent; only
	// the answer is narrower.
	SyncDatabase(ctx context.Context, desired provisioner.DatabaseInfo, previous *provisioner.DatabaseInfo) (bool, error)
	DropDatabase(ctx context.Context, db provisioner.DatabaseInfo) error
	SyncDatabaseUser(ctx context.Context, desired provisioner.DatabaseUserInfo, previous *provisioner.DatabaseUserInfo) (bool, error)
	DropDatabaseUser(ctx context.Context, user provisioner.DatabaseUserInfo) error
	// ObjectExists reports whether a database (KindDatabase) or a login
	// user/role (KindUser) with this name exists on the server. A
	// leader-guarded engine returns ErrReplicaSkip on a streaming replica.
	ObjectExists(ctx context.Context, kind, name string) (bool, error)
}
