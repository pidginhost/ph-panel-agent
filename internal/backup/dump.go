package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	dbprov "github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

const (
	// databaseClientTimeout ceilings one dump, listing or reload. A tenant
	// database can be tens of gigabytes, so this only has to stop a wedged
	// client, not bound the work.
	databaseClientTimeout = 6 * time.Hour
	// databaseProbeTimeout ceilings the login check that precedes a reload.
	databaseProbeTimeout = time.Minute
	// databaseClientStdoutLimit and databaseClientStderrLimit bound what a
	// probe or reload can make the agent hold. Client diagnostics may quote
	// passwords or tenant data and must not reach errors or progress events.
	databaseClientStdoutLimit = 1024 * 1024
	databaseClientStderrLimit = 256 * 1024
	// restoreListLimit bounds pg_restore's table of contents, one short
	// line per archived object.
	restoreListLimit = 64 * 1024 * 1024
	// postgresHost is where a tenant's PostgreSQL login is accepted with its
	// password; DatabaseService connects the same way.
	postgresHost = "127.0.0.1"
)

// pgArchiveMagic opens every archive pg_dump writes in its custom format,
// which is the only format the reload accepts. A plain script is read by
// psql, and psql acts on the meta-commands in it.
var pgArchiveMagic = []byte("PGDMP")

// foreignDefaultACL matches a default-privileges entry in pg_restore's table
// of contents: "<id>; <catalog oid> <oid> DEFAULT ACL <schema> <tag> <owner>".
// The entry type directly follows the two ids pg_restore prints, so no
// object name can make another entry look like one.
var foreignDefaultACL = regexp.MustCompile(`^\d+; \d+ \d+ DEFAULT ACL `)

// databaseClient is one tenant database with the login its clients connect
// with and the system account they run as.
//
// A tenant controls every name, comment and row in its database, and the
// clients that write and replay a dump act on meta-commands read from their
// input (`system` and `source` for mariadb, `\!` and `\i` for psql), with
// object names in dump comments as the classic way in. So every client that
// reads or writes the tenant's data runs as the tenant with the database's own
// login; only fixed DDL the agent builds from validated names runs privileged.
type databaseClient struct {
	family string
	db     DatabaseRef
	cred   *tenantcmd.Credential
}

// databaseReload is one checked reload: its client and the restored dump.
type databaseReload struct {
	client   databaseClient
	dumpPath string
	listPath string
	cleanup  func()
}

func databaseFamily(engine string) (string, error) {
	switch strings.ToLower(engine) {
	case "mariadb", "mysql":
		return dbprov.FamilyMariaDB, nil
	case "postgresql", "postgres":
		return dbprov.FamilyPostgreSQL, nil
	default:
		return "", fmt.Errorf("unknown engine %q", engine)
	}
}

// databaseClient checks everything a client needs before one starts: names
// safe to pass to a client and to quote into DDL, a cached login, and the
// tenant's system account. None of them falls back to root.
func (r *Runner) databaseClient(account string, db DatabaseRef) (databaseClient, error) {
	family, err := databaseFamily(db.Engine)
	if err != nil {
		return databaseClient{}, fmt.Errorf("database %q: %w", db.Name, err)
	}
	if err := dbprov.ValidateIdentifier(family, db.Name); err != nil {
		return databaseClient{}, fmt.Errorf("database %q: %w", db.Name, err)
	}
	if err := dbprov.ValidateUserIdentifier(family, db.Username); err != nil {
		return databaseClient{}, fmt.Errorf("database %q login: %w", db.Name, err)
	}
	if db.Password == "" {
		return databaseClient{}, fmt.Errorf("database %q: no cached credential for its login", db.Name)
	}
	cred, err := r.credential(account)
	if err != nil {
		return databaseClient{}, fmt.Errorf("database %q: %w", db.Name, err)
	}
	cred, err = cred.WithTenantCgroup(r.cgroupBase, account)
	if err != nil {
		return databaseClient{}, fmt.Errorf("database %q: %w", db.Name, err)
	}
	return databaseClient{family: family, db: db, cred: cred}, nil
}

// env carries the one password the client needs and nothing of the agent's.
func (c databaseClient) env() []string {
	if c.family == dbprov.FamilyMariaDB {
		return tenantcmd.DatabaseEnv("MYSQL_PWD=" + c.db.Password)
	}
	return tenantcmd.DatabaseEnv("PGPASSWORD=" + c.db.Password)
}

func (c databaseClient) postgresLogin() []string {
	return []string{
		"--no-password",
		"--host=" + postgresHost,
		"--username=" + c.db.Username,
		"--dbname=" + c.db.Name,
	}
}

func (c databaseClient) spec(timeout time.Duration) tenantcmd.Spec {
	return tenantcmd.Spec{
		Timeout:     timeout,
		Env:         c.env(),
		StdoutLimit: databaseClientStdoutLimit,
		StderrLimit: databaseClientStderrLimit,
		Credential:  c.cred,
	}
}

// dumpDatabase dumps one database into <stageDir>/db-<engine>-<name>.sql
// and returns the path. MariaDB dumps are SQL; PostgreSQL dumps are
// custom-format archives, which the reload hands to pg_restore rather than
// psql.
func (r *Runner) dumpDatabase(ctx context.Context, account string, db DatabaseRef, stageDir string) (string, error) {
	c, err := r.databaseClient(account, db)
	if err != nil {
		return "", fmt.Errorf("dump: %w", err)
	}
	out := filepath.Join(stageDir, dumpFilename(c.family, db.Name))
	var command string
	var args []string
	switch c.family {
	case dbprov.FamilyMariaDB:
		command = "mariadb-dump"
		args = []string{
			"--single-transaction",
			"--routines",
			"--triggers",
			"--quick",
			"--protocol=socket",
			"--user=" + db.Username,
			db.Name,
		}
	default:
		command = "pg_dump"
		args = append([]string{"--format=custom"}, c.postgresLogin()...)
	}
	if err := r.dumpTo(ctx, c, out, command, args...); err != nil {
		return "", err
	}
	return out, nil
}

// dumpTo writes one dump into the root-only stage. The agent creates the
// file and hands the dropped client its descriptor, so the client can write
// the dump and reach nothing else in the stage.
func (r *Runner) dumpTo(ctx context.Context, c databaseClient, out, command string, args ...string) error {
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- out is the runner's own stage path, named from a validated database identifier
	if err != nil {
		return fmt.Errorf("%s %s: create dump file: %w", command, c.db.Name, err)
	}
	spec := c.spec(databaseClientTimeout)
	spec.Stdout = f
	_, _, runErr := r.runClient(ctx, spec, command, args...)
	closeErr := f.Close()
	if runErr != nil {
		return fmt.Errorf("%s %s: %w", command, c.db.Name, runErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%s %s: close dump file: %w", command, c.db.Name, closeErr)
	}
	return nil
}

// prepareReload checks one database before any is dropped: its client can
// be built, the restored dump is a regular file in the format its loader
// reads, and the tenant's login is accepted. A root client could always
// reload; the tenant's login can be refused, and finding that out after the
// drop would leave the tenant with neither database.
func (r *Runner) prepareReload(ctx context.Context, account string, db DatabaseRef, dumpPath string) (databaseReload, error) {
	c, err := r.databaseClient(account, db)
	if err != nil {
		return databaseReload{}, fmt.Errorf("reload: %w", err)
	}
	if err := checkDumpFormat(c, dumpPath); err != nil {
		return databaseReload{}, err
	}
	if err := r.probeLogin(ctx, c); err != nil {
		return databaseReload{}, err
	}
	reload := databaseReload{client: c, dumpPath: dumpPath}
	if c.family == dbprov.FamilyPostgreSQL {
		listing, err := r.restoreListing(ctx, c, dumpPath)
		if err != nil {
			return databaseReload{}, err
		}
		reload.listPath, reload.cleanup, err = writeRestoreList(skipForeignDefaultPrivileges(listing, c.db.Username), c.cred)
		if err != nil {
			return databaseReload{}, fmt.Errorf("pg_restore %s: %w", c.db.Name, err)
		}
		// Listing alone only reads the table of contents. Read and decompress
		// the selected data too, without connecting to a database, so a
		// truncated archive cannot be discovered only after DROP DATABASE.
		if err := r.validatePostgresArchive(ctx, reload); err != nil {
			reload.cleanup()
			return databaseReload{}, err
		}
	}
	return reload, nil
}

func checkDumpFormat(c databaseClient, dumpPath string) error {
	f, err := openDump(dumpPath)
	if err != nil {
		return fmt.Errorf("reload %s: %w", c.db.Name, err)
	}
	defer f.Close()
	if c.family != dbprov.FamilyPostgreSQL {
		return nil
	}
	head := make([]byte, len(pgArchiveMagic))
	if _, err := io.ReadFull(f, head); err != nil || !bytes.Equal(head, pgArchiveMagic) {
		return fmt.Errorf("reload %s: restored dump is not a pg_dump custom-format archive; refusing to replay it", c.db.Name)
	}
	return nil
}

func (r *Runner) probeLogin(ctx context.Context, c databaseClient) error {
	var command string
	var args []string
	switch c.family {
	case dbprov.FamilyMariaDB:
		command = "mariadb"
		args = []string{
			"--protocol=socket",
			"--user=" + c.db.Username,
			"--batch",
			"--skip-column-names",
			"--execute=SELECT 1",
		}
	default:
		command = "psql"
		args = append([]string{"--no-psqlrc", "--tuples-only", "--no-align", "--command=SELECT 1"}, c.postgresLogin()...)
	}
	_, _, err := r.runClient(ctx, c.spec(databaseProbeTimeout), command, args...)
	if err != nil {
		return fmt.Errorf("reload %s: login check failed, nothing was dropped: %w", c.db.Name, err)
	}
	return nil
}

// reloadDatabase recreates the database with fixed, agent-built DDL, then
// replays the dump through the tenant's own client.
func (r *Runner) reloadDatabase(ctx context.Context, reload databaseReload) error {
	c := reload.client
	if c.family == dbprov.FamilyMariaDB {
		if err := r.recreateMySQL(ctx, c.db.Name); err != nil {
			return err
		}
		return r.loadMySQL(ctx, c, reload.dumpPath)
	}
	if err := r.recreatePostgres(ctx, c.db.Name, c.db.Username); err != nil {
		return err
	}
	return r.loadPostgres(ctx, reload)
}

// recreateMySQL drops and recreates the database for a clean start (orphaned
// triggers or events from a partial restore would otherwise linger). It runs
// as root through the unix socket; the name is validated and quoted, and the
// tenant's grants live in mysql.db, so they survive the drop.
func (r *Runner) recreateMySQL(ctx context.Context, name string) error {
	ident := dbprov.QuoteIdentMySQL(name)
	result, err := r.exec.Run(ctx, "mariadb", "-e",
		fmt.Sprintf("DROP DATABASE IF EXISTS %s; CREATE DATABASE %s;", ident, ident),
	)
	if err != nil {
		return fmt.Errorf("mariadb drop/create %s: %w", name, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("mariadb drop/create %s exit %d: %s", name, result.ExitCode, dbprov.MariaDBErrorCode(result.Stderr))
	}
	return nil
}

// loadMySQL replays the dump as the tenant in binary mode, which turns off
// every client command but DELIMITER and \C, so `system`, `source` and `\!`
// in a dump are refused rather than run.
func (r *Runner) loadMySQL(ctx context.Context, c databaseClient, dumpPath string) error {
	dump, err := openDump(dumpPath)
	if err != nil {
		return fmt.Errorf("mariadb reload %s: %w", c.db.Name, err)
	}
	defer dump.Close()
	spec := c.spec(databaseClientTimeout)
	spec.Stdin = dump
	_, _, err = r.runClient(ctx, spec, "mariadb",
		"--binary-mode",
		"--protocol=socket",
		"--user="+c.db.Username,
		"--database="+c.db.Name,
	)
	if err != nil {
		return fmt.Errorf("mariadb reload %s: %w", c.db.Name, err)
	}
	return nil
}

// recreatePostgres drops and recreates the database as the postgres
// superuser, owned by the tenant's role so the tenant's pg_restore can
// create objects in it. Each statement is its own psql call because DROP and
// CREATE DATABASE may not run inside a transaction block.
func (r *Runner) recreatePostgres(ctx context.Context, name, owner string) error {
	for _, sql := range []string{
		fmt.Sprintf("DROP DATABASE IF EXISTS %s;", dbprov.QuoteIdentPG(name)),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s;", dbprov.QuoteIdentPG(name), dbprov.QuoteIdentPG(owner)),
		// As the provisioner does: only the tenant's own logins may connect.
		fmt.Sprintf("REVOKE ALL ON DATABASE %s FROM PUBLIC;", dbprov.QuoteIdentPG(name)),
	} {
		res, err := r.exec.Run(ctx, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1", "--command="+sql)
		if err != nil {
			return fmt.Errorf("psql recreate %s: %w", name, err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("psql recreate %s exit %d: %s", name, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
	}
	return nil
}

// loadPostgres replays a custom-format archive as the tenant. pg_restore
// sends each entry to the server itself, so nothing in the archive reaches
// psql. Objects become the tenant role's (--no-owner); a reload cannot hand
// them to another role.
func (r *Runner) loadPostgres(ctx context.Context, reload databaseReload) error {
	c := reload.client
	dump, err := openDump(reload.dumpPath)
	if err != nil {
		return fmt.Errorf("pg_restore %s: %w", c.db.Name, err)
	}
	defer dump.Close()
	spec := c.spec(databaseClientTimeout)
	spec.Stdin = dump
	args := append([]string{"--no-owner", "--use-list=" + reload.listPath}, c.postgresLogin()...)
	_, _, err = r.runClient(ctx, spec, "pg_restore", args...)
	if err != nil {
		return fmt.Errorf("pg_restore %s: %w", c.db.Name, err)
	}
	return nil
}

func (r *Runner) validatePostgresArchive(ctx context.Context, reload databaseReload) error {
	c := reload.client
	dump, err := openDump(reload.dumpPath)
	if err != nil {
		return fmt.Errorf("pg_restore %s: %w", c.db.Name, err)
	}
	defer dump.Close()
	spec := c.spec(databaseClientTimeout)
	spec.Env = tenantcmd.DatabaseEnv()
	spec.Stdin = dump
	spec.Stdout = io.Discard
	_, _, err = r.runClient(ctx, spec, "pg_restore", "--no-owner", "--use-list="+reload.listPath, "--file=-")
	if err != nil {
		return fmt.Errorf("pg_restore %s: validate archive: %w", c.db.Name, err)
	}
	return nil
}

// restoreListing reads the archive's table of contents as the tenant. It
// connects to nothing, so it gets no password.
func (r *Runner) restoreListing(ctx context.Context, c databaseClient, dumpPath string) (string, error) {
	dump, err := openDump(dumpPath)
	if err != nil {
		return "", fmt.Errorf("pg_restore %s: %w", c.db.Name, err)
	}
	defer dump.Close()
	stdout, _, err := r.runClient(ctx, tenantcmd.Spec{
		Timeout:     databaseClientTimeout,
		Env:         tenantcmd.DatabaseEnv(),
		Stdin:       dump,
		StdoutLimit: restoreListLimit,
		StderrLimit: databaseClientStderrLimit,
		Credential:  c.cred,
	}, "pg_restore", "--list")
	if err != nil {
		return "", fmt.Errorf("pg_restore %s: list archive: %w", c.db.Name, err)
	}
	return stdout, nil
}

// skipForeignDefaultPrivileges comments out the archive entries the tenant
// cannot replay: default privileges that belong to another role. Earlier
// agent versions granted a tenant's extra database users their default
// privileges as the postgres superuser, so an archive of such a database can
// carry "ALTER DEFAULT PRIVILEGES FOR ROLE postgres", which only a member of
// that role may run and which never reached a tenant's table anyway.
// Everything else, including the tenant's own grants and the default
// privileges the owner role holds, is restored as archived. The owner is the
// entry's last field; the roles the agent creates contain no spaces.
func skipForeignDefaultPrivileges(listing, role string) string {
	lines := strings.Split(listing, "\n")
	for i, line := range lines {
		if !foreignDefaultACL.MatchString(line) {
			continue
		}
		fields := strings.Fields(line)
		if fields[len(fields)-1] != role {
			lines[i] = ";" + line
		}
	}
	return strings.Join(lines, "\n")
}

// writeRestoreList puts the list where the dropped pg_restore can read it: a
// fresh root-owned directory the tenant's group may traverse but not change,
// holding one root-owned file only that group may read. Other tenants must not
// learn object names from the TOC. An unprivileged agent keeps both private
// to itself. The returned cleanup removes both.
func writeRestoreList(list string, cred *tenantcmd.Credential) (string, func(), error) {
	if os.Geteuid() == 0 && cred == nil {
		return "", nil, errors.New("restore list requires the tenant credential")
	}
	dir, err := os.MkdirTemp("", "phpanel-restore-list-")
	if err != nil {
		return "", nil, fmt.Errorf("create restore list directory: %w", err)
	}
	cleanup := func() {
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("backup: remove restore list", "dir", dir, "error", err)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- this private directory needs owner traversal while the list is prepared
		cleanup()
		return "", nil, fmt.Errorf("restore list directory: %w", err)
	}
	path := filepath.Join(dir, "restore.list")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path is inside the directory just created
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("create restore list: %w", err)
	}
	_, writeErr := f.WriteString(list)
	var ownerErr error
	mode := os.FileMode(0o600)
	if os.Geteuid() == 0 {
		// Root retains ownership so the tenant cannot chmod or rewrite it.
		ownerErr = f.Chown(-1, cred.GID)
		mode = 0o640
	}
	chmodErr := f.Chmod(mode)
	closeErr := f.Close()
	if err := errors.Join(writeErr, ownerErr, chmodErr, closeErr); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write restore list: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, -1, cred.GID); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("restore list directory group: %w", err)
		}
		if err := os.Chmod(dir, 0o710); err != nil { // #nosec G302 -- only the tenant group can traverse; root retains ownership and sole write access
			cleanup()
			return "", nil, fmt.Errorf("restore list directory access: %w", err)
		}
	}
	return path, cleanup, nil
}

// openDump opens a restored dump without following a link or blocking on a
// FIFO and insists on a regular file, so a client's stdin is the dump and
// nothing else.
func openDump(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- path is the runner's own restore root, named from a validated database identifier
	if err != nil {
		return nil, fmt.Errorf("open restored dump: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("stat restored dump: %w", err)
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("restored dump %s is not a regular file", filepath.Base(path))
	}
	return f, nil
}

// dumpFilename names a database's dump in the stage and the manifest. The
// engine goes through databaseFamily first, the same mapping that picks the
// client, so a database desired state names by an alias ("mysql",
// "postgres") is dumped and restored under one name. An unknown engine keeps
// its own name; the dump or reload of it fails on the engine anyway.
func dumpFilename(engine, name string) string {
	if family, err := databaseFamily(engine); err == nil {
		engine = family
	}
	// Sanitise: db names are agent-controlled, but the filename
	// goes onto the FS so guard against path traversal anyway.
	clean := strings.NewReplacer("/", "_", "..", "_", string(os.PathSeparator), "_").Replace(name)
	return fmt.Sprintf("db-%s-%s.sql", strings.ToLower(engine), clean)
}

func validateTenantHomeDir(homeDir string) error {
	clean := filepath.Clean(homeDir)
	if !filepath.IsAbs(clean) || clean == string(os.PathSeparator) || clean == "/home" || !strings.HasPrefix(clean, "/home/") {
		return fmt.Errorf("unsafe tenant home dir %q", homeDir)
	}
	return nil
}
