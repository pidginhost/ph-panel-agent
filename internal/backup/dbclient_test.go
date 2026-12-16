package backup_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// A tenant controls every object name, comment and row in its own database,
// and the clients that write and replay a dump act on meta-commands read from
// their input -- `system` and `source` for mariadb, `\!` and `\i` for psql --
// with object names in dump comments as the classic way in (CVE-2024-21096,
// CVE-2025-8714/8715). So a tenant-triggered backup or restore must never run
// a client as root: every dump and reload runs as the tenant's own system
// account with the database's own login, and only fixed, agent-built DDL
// (DROP and CREATE DATABASE) still runs privileged.

var tenantAccount = &tenantcmd.Credential{UID: 1001, GID: 1001}

// resolveAlice is the account resolver the tests install. It only knows the
// tenant the specs below name, so a runner that resolved any other account
// (the request's, root's) fails loudly.
func resolveAlice(username string) (*tenantcmd.Credential, error) {
	if username != "alice" {
		return nil, fmt.Errorf("unexpected account %q", username)
	}
	return tenantAccount, nil
}

// clientCall is one database client launch as the runner handed it to
// tenantcmd.
type clientCall struct {
	Command    string
	Args       []string
	Credential *tenantcmd.Credential
	Env        []string
	Stdin      []byte
	StdoutPath string
}

func (c clientCall) has(arg string) bool { return slices.Contains(c.Args, arg) }

// recordingClients stands in for tenantcmd.Run. respond scripts a client's
// behaviour; by default a dump client writes a small body to its stdout.
type recordingClients struct {
	mu      sync.Mutex
	calls   []clientCall
	respond func(call clientCall, spec tenantcmd.Spec) (string, string, error)
}

func (c *recordingClients) run(_ context.Context, spec tenantcmd.Spec, command string, args ...string) (string, string, error) {
	call := clientCall{
		Command:    command,
		Args:       append([]string(nil), args...),
		Credential: spec.Credential,
		Env:        append([]string(nil), spec.Env...),
	}
	if spec.Stdin != nil {
		body, err := io.ReadAll(spec.Stdin)
		if err != nil {
			return "", "", err
		}
		call.Stdin = body
	}
	if f, ok := spec.Stdout.(*os.File); ok {
		call.StdoutPath = f.Name()
	}
	c.mu.Lock()
	c.calls = append(c.calls, call)
	c.mu.Unlock()
	if c.respond != nil {
		return c.respond(call, spec)
	}
	if spec.Stdout != nil {
		if _, err := io.WriteString(spec.Stdout, "-- dump of "+command+"\n"); err != nil {
			return "", "", err
		}
	}
	return "", "", nil
}

func (c *recordingClients) snapshot() []clientCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]clientCall(nil), c.calls...)
}

func newRecordingRunner(t *testing.T) (*backup.Runner, *platform.MockExecutor, *recordingClients, string) {
	t.Helper()
	cfg, mock, stage := fixture(t)
	clients := &recordingClients{}
	r := backup.NewRunner(cfg, mock, stage).WithDatabaseClientsForTest(resolveAlice, clients.run)
	return r, mock, clients, stage
}

func resticBackupOK(args []string) (platform.CmdResult, error) {
	if len(args) > 0 && args[0] == "backup" {
		return platform.CmdResult{Stdout: `{"message_type":"summary","snapshot_id":"` + backupSnapshotID + `","total_bytes_processed":1}` + "\n"}, nil
	}
	return platform.CmdResult{}, nil
}

// requireTenantClient checks everything a dropped client must carry: the
// tenant's own account, and an environment holding nothing but process basics
// and the one password the client needs.
func requireTenantClient(t *testing.T, call clientCall, passwordVar, password string) {
	t.Helper()
	require.Equal(t, tenantAccount, call.Credential, "%s must run as the tenant, never as root", call.Command)
	assert.True(t, slices.Contains(call.Env, passwordVar+"="+password), "%s is missing its database password", call.Command)
	for _, value := range call.Env {
		key, _, _ := strings.Cut(value, "=")
		assert.Contains(t, []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", passwordVar}, key,
			"%s inherited an agent environment variable", call.Command)
	}
	for _, arg := range call.Args {
		assert.NotContains(t, arg, password, "%s carries its password in argv, which /proc exposes", call.Command)
	}
}

func rootCommands(mock *platform.MockExecutor) []string {
	var out []string
	for _, c := range mock.History() {
		out = append(out, c.Command+" "+strings.Join(c.Args, " "))
	}
	return out
}

func TestBackupDumpsRunAsTheTenant(t *testing.T) {
	for _, tc := range []struct {
		engine      string
		command     string
		passwordVar string
		login       string
		format      string
	}{
		{"mariadb", "mariadb-dump", "MYSQL_PWD", "--user=alice_db", ""},
		{"postgresql", "pg_dump", "PGPASSWORD", "--username=alice_db", "--format=custom"},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			mock.RegisterFunc("restic", withRestoreSize(resticBackupOK))

			_, step, err := r.Backup(context.Background(), backup.TenantSpec{
				ID:        "tenant-1",
				Username:  "alice",
				Databases: []backup.DatabaseRef{{Name: "alice_db", Engine: tc.engine, Username: "alice_db", Password: "tenant-secret"}},
			})
			require.NoError(t, err, "step=%s", step)

			calls := clients.snapshot()
			require.Len(t, calls, 1)
			dump := calls[0]
			require.Equal(t, tc.command, dump.Command)
			requireTenantClient(t, dump, tc.passwordVar, "tenant-secret")
			assert.True(t, dump.has(tc.login), "%s must connect with the database's own login: %v", tc.command, dump.Args)
			if tc.format != "" {
				assert.True(t, dump.has(tc.format), "pg_dump must write the custom format pg_restore reads: %v", dump.Args)
			}
			// The agent opens the dump in the root-only stage and hands the
			// client the descriptor; the client never names a path there.
			require.Equal(t, filepath.Join(stage, "alice", "db-"+tc.engine+"-alice_db.sql"), dump.StdoutPath)
			for _, arg := range dump.Args {
				assert.NotContains(t, arg, stage, "the dropped client cannot open a path in the root-only stage")
			}
			for _, c := range rootCommands(mock) {
				assert.NotRegexp(t, `^(sh|sudo|runuser|mariadb|mariadb-dump|pg_dump|psql) `, c, "no database client may run as root during a backup")
			}
		})
	}
}

// TestRestoreReplaysACraftedMariaDBDumpOnlyThroughTheTenant is the core of the
// fix: the restored dump carries a shell escape, and the only process that
// ever reads it is the tenant's own client in binary mode, which refuses
// client commands outright. The root side only drops and recreates the
// database with SQL the agent built.
func TestRestoreReplaysACraftedMariaDBDumpOnlyThroughTheTenant(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	crafted := []byte("-- MariaDB dump\n/*!40101 SET NAMES utf8mb4 */;\n\\! touch /root/owned\nsystem touch /root/owned\nCREATE TABLE t (id int);\n")
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			writeRestoredDump(t, resticTarget(t, args), stage, "alice", "mariadb", "alice_wp", crafted)
		}
		return platform.CmdResult{}, nil
	}))
	mock.Register("mariadb", platform.CmdResult{}, nil)

	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
	}, "snap-1")
	require.NoError(t, err, "step=%s", step)

	require.Equal(t, []string{"mariadb -e DROP DATABASE IF EXISTS `alice_wp`; CREATE DATABASE `alice_wp`;"},
		filterPrefix(rootCommands(mock), "mariadb "), "root runs only the agent-built recreate")
	for _, c := range mock.History() {
		assert.NotEqual(t, "sh", c.Command, "no shell pipes the dump into a root client")
		assert.NotContains(t, strings.Join(c.Args, " "), "owned", "the dump never reaches a root process")
	}

	calls := clients.snapshot()
	require.Len(t, calls, 2)
	probe, load := calls[0], calls[1]
	requireTenantClient(t, probe, "MYSQL_PWD", "tenant-secret")
	assert.Empty(t, probe.Stdin, "the credential probe reads no dump")
	require.Equal(t, "mariadb", load.Command)
	requireTenantClient(t, load, "MYSQL_PWD", "tenant-secret")
	assert.True(t, load.has("--binary-mode"), "binary mode stops the client acting on system, source and \\! in the dump: %v", load.Args)
	assert.True(t, load.has("--user=alice_wp"), "the load connects with the database's own login: %v", load.Args)
	assert.Equal(t, crafted, load.Stdin, "the tenant client receives the dump itself")
}

func TestRestoreReloadsPostgreSQLThroughTheTenant(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	archive := []byte("PGDMP\x01\x10\x00 restored archive")
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			writeRestoredDump(t, resticTarget(t, args), stage, "alice", "postgresql", "alice_pg", archive)
		}
		return platform.CmdResult{}, nil
	}))
	mock.Register("sudo", platform.CmdResult{}, nil)
	var listPath string
	var listBody string
	clients.respond = func(call clientCall, _ tenantcmd.Spec) (string, string, error) {
		switch {
		case call.Command == "pg_restore" && call.has("--list"):
			return strings.Join([]string{
				";",
				"; Selected TOC Entries:",
				";",
				"215; 1259 16386 TABLE public t alice_pg",
				"3345; 0 16386 TABLE DATA public t alice_pg",
				"3346; 0 0 ACL public TABLE t alice_pg",
				"3347; 826 16390 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES postgres",
				"3348; 826 16391 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES alice_pg",
				"",
			}, "\n"), "", nil
		case call.Command == "pg_restore":
			for _, arg := range call.Args {
				if strings.HasPrefix(arg, "--use-list=") {
					listPath = strings.TrimPrefix(arg, "--use-list=")
				}
			}
			body, err := os.ReadFile(listPath) // #nosec G304 -- path chosen by the runner under test
			if err != nil {
				return "", "", err
			}
			listBody = string(body)
		}
		return "", "", nil
	}

	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_pg", Engine: "postgresql", Username: "alice_pg", Password: "tenant-secret"}},
	}, "snap-1")
	require.NoError(t, err, "step=%s", step)

	root := rootCommands(mock)
	require.Len(t, root, 6, "the restic version probe, the restore-size probe, restic restore, and the three superuser statements: %v", root)
	assert.Equal(t, "restic version", root[0])
	assert.Equal(t, "restic stats --json --mode restore-size -- snap-1", root[1])
	assert.Equal(t, `sudo -u postgres psql --no-psqlrc --set=ON_ERROR_STOP=1 --command=DROP DATABASE IF EXISTS "alice_pg";`, root[3])
	assert.Equal(t, `sudo -u postgres psql --no-psqlrc --set=ON_ERROR_STOP=1 --command=CREATE DATABASE "alice_pg" OWNER "alice_pg";`, root[4],
		"the recreated database must belong to the tenant role that reloads it")
	assert.Equal(t, `sudo -u postgres psql --no-psqlrc --set=ON_ERROR_STOP=1 --command=REVOKE ALL ON DATABASE "alice_pg" FROM PUBLIC;`, root[5],
		"other roles must not connect to the recreated database")

	calls := clients.snapshot()
	require.Len(t, calls, 4)
	probe, list, validate, load := calls[0], calls[1], calls[2], calls[3]
	require.Equal(t, "psql", probe.Command)
	requireTenantClient(t, probe, "PGPASSWORD", "tenant-secret")
	assert.True(t, probe.has("--dbname=alice_pg"), "the probe proves the login before the database is dropped: %v", probe.Args)

	require.Equal(t, "pg_restore", list.Command)
	require.Equal(t, tenantAccount, list.Credential)
	assert.Equal(t, archive, list.Stdin)
	require.Equal(t, "pg_restore", validate.Command)
	require.Equal(t, tenantAccount, validate.Credential)
	assert.True(t, validate.has("--file=-"), "read the archive without executing its SQL")
	assert.Equal(t, archive, validate.Stdin)
	assert.NotContains(t, strings.Join(validate.Env, "\n"), "PGPASSWORD=", "offline validation needs no password")

	require.Equal(t, "pg_restore", load.Command)
	requireTenantClient(t, load, "PGPASSWORD", "tenant-secret")
	assert.Equal(t, archive, load.Stdin, "pg_restore reads the archive the agent opened")
	for _, want := range []string{"--no-owner", "--no-password", "--host=127.0.0.1", "--username=alice_pg", "--dbname=alice_pg"} {
		assert.True(t, load.has(want), "pg_restore missing %s: %v", want, load.Args)
	}
	require.NotEmpty(t, listPath)
	assert.Contains(t, listBody, "\n3348; 826 16391 DEFAULT ACL", "the tenant's own default privileges are restored")
	assert.Contains(t, listBody, "\n;3347; 826 16390 DEFAULT ACL", "another role's default privileges are skipped, not failed on")
	assert.Contains(t, listBody, "\n3346; 0 0 ACL public TABLE t alice_pg", "grants on the tenant's own objects are restored")
	_, statErr := os.Stat(listPath)
	assert.True(t, os.IsNotExist(statErr), "the restore list must be removed after use")
}

func TestRestoreRefusesAPlainPostgreSQLDumpBeforeDropping(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			writeRestoredDump(t, resticTarget(t, args), stage, "alice", "postgresql", "alice_pg",
				[]byte("--\n-- PostgreSQL database dump\n--\n\\! touch /root/owned\n"))
		}
		return platform.CmdResult{}, nil
	}))
	mock.Register("sudo", platform.CmdResult{}, nil)

	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_pg", Engine: "postgresql", Username: "alice_pg", Password: "tenant-secret"}},
	}, "snap-1")
	require.Error(t, err)
	assert.Equal(t, "db_reload", step)
	assert.Contains(t, err.Error(), "custom-format")
	assert.Empty(t, filterPrefix(rootCommands(mock), "sudo "), "a plain script must be refused before the database is dropped")
	assert.Empty(t, clients.snapshot(), "no client may read a plain script")
}

// TestRestoreChecksEveryDatabaseBeforeDroppingAny covers the new failure the
// tenant login brings: the root client could always reload, the tenant's can
// be refused. Every database is checked before any is dropped, so a stale
// password never leaves a tenant without the database it had.
func TestRestoreChecksEveryDatabaseBeforeDroppingAny(t *testing.T) {
	for _, tc := range []struct {
		name    string
		second  backup.DatabaseRef
		account func(string) (*tenantcmd.Credential, error)
		probe   error
		wantErr string
	}{
		{
			name:    "login refused",
			second:  backup.DatabaseRef{Name: "alice_two", Engine: "mariadb", Username: "alice_two", Password: "stale"},
			probe:   errors.New("exit status 1"),
			wantErr: "exit status 1",
		},
		{
			name:    "no cached password",
			second:  backup.DatabaseRef{Name: "alice_two", Engine: "mariadb", Username: "alice_two"},
			wantErr: "no cached credential",
		},
		{
			name:    "unsafe name",
			second:  backup.DatabaseRef{Name: "alice`two", Engine: "mariadb", Username: "alice_two", Password: "p"},
			wantErr: "invalid SQL identifier",
		},
		{
			name:    "account unresolved",
			second:  backup.DatabaseRef{Name: "alice_two", Engine: "mariadb", Username: "alice_two", Password: "p"},
			account: func(string) (*tenantcmd.Credential, error) { return nil, errors.New("unknown user alice") },
			wantErr: "unknown user alice",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			if tc.account != nil {
				r.WithDatabaseClientsForTest(tc.account, nil)
			}
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				if len(args) > 0 && args[0] == "restore" {
					target := resticTarget(t, args)
					restored := restoredStagePath(target, stage, "alice")
					require.NoError(t, os.MkdirAll(restored, 0o700))
					names := []string{"db-mariadb-alice_one.sql", "db-mariadb-" + tc.second.Name + ".sql"}
					for _, name := range names {
						require.NoError(t, os.WriteFile(filepath.Join(restored, name), []byte("CREATE TABLE t (id int);\n"), 0o600))
					}
					writeTestManifest(t, restored, names...)
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("mariadb", platform.CmdResult{}, nil)
			clients.respond = func(call clientCall, _ tenantcmd.Spec) (string, string, error) {
				if tc.probe != nil && call.has("--user=alice_two") {
					return "", "Access denied", tc.probe
				}
				return "", "", nil
			}

			step, err := r.Restore(context.Background(), backup.TenantSpec{
				ID:       "tenant-1",
				Username: "alice",
				Databases: []backup.DatabaseRef{
					{Name: "alice_one", Engine: "mariadb", Username: "alice_one", Password: "p"},
					tc.second,
				},
			}, "snap-1")
			require.Error(t, err)
			assert.Equal(t, "db_reload", step)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, filterPrefix(rootCommands(mock), "mariadb "), "no database may be dropped before every one is checked")
			for _, call := range clients.snapshot() {
				assert.False(t, call.has("--binary-mode"), "no dump may be loaded before every database is checked")
			}
		})
	}
}

func TestBackupRefusesADatabaseItCannotDumpAsTheTenant(t *testing.T) {
	for _, tc := range []struct {
		name    string
		db      backup.DatabaseRef
		wantErr string
	}{
		{"no cached password", backup.DatabaseRef{Name: "alice_db", Engine: "mariadb", Username: "alice_db"}, "no cached credential"},
		{"no login", backup.DatabaseRef{Name: "alice_db", Engine: "postgresql", Password: "p"}, "invalid SQL identifier"},
		{"option-shaped name", backup.DatabaseRef{Name: "--execute=x", Engine: "mariadb", Username: "alice_db", Password: "p"}, "invalid SQL identifier"},
		{"reserved name", backup.DatabaseRef{Name: "mysql", Engine: "mariadb", Username: "alice_db", Password: "p"}, "reserved"},
		{"unknown engine", backup.DatabaseRef{Name: "alice_db", Engine: "oracle", Username: "alice_db", Password: "p"}, "unknown engine"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, mock, clients, _ := newRecordingRunner(t)
			mock.RegisterFunc("restic", withRestoreSize(resticBackupOK))
			_, step, err := r.Backup(context.Background(), backup.TenantSpec{
				ID:        "tenant-1",
				Username:  "alice",
				Databases: []backup.DatabaseRef{tc.db},
			})
			require.Error(t, err)
			assert.Equal(t, "dump", step)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, clients.snapshot(), "no client may start for a database the tenant cannot dump")
		})
	}
}

func TestRestorePreparesEveryPostgresArchiveBeforeDropping(t *testing.T) {
	for _, failure := range []string{"list archive", "write list", "read archive data"} {
		t.Run(failure, func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			if failure == "write list" {
				t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
			}
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				if args[0] == "restore" {
					restored := restoredStagePath(resticTarget(t, args), stage, "alice")
					require.NoError(t, os.MkdirAll(restored, 0o700))
					for _, name := range []string{"one", "two"} {
						require.NoError(t, os.WriteFile(filepath.Join(restored, "db-postgresql-alice_"+name+".sql"), []byte("PGDMP "+name), 0o600))
					}
					writeTestManifest(t, restored, "db-postgresql-alice_one.sql", "db-postgresql-alice_two.sql")
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("sudo", platform.CmdResult{}, nil)
			var lists []string
			clients.respond = func(call clientCall, _ tenantcmd.Spec) (string, string, error) {
				for _, arg := range call.Args {
					if path, ok := strings.CutPrefix(arg, "--use-list="); ok {
						lists = append(lists, path)
					}
				}
				if call.has("--list") && string(call.Stdin) == "PGDMP two" && failure == "list archive" {
					return "", "unsupported archive version", errors.New("exit status 1")
				}
				if call.has("--file=-") && string(call.Stdin) == "PGDMP two" && failure == "read archive data" {
					return "", "unexpected end of file", errors.New("exit status 1")
				}
				return "", "", nil
			}
			step, err := r.Restore(context.Background(), backup.TenantSpec{
				ID: "tenant-1", Username: "alice",
				Databases: []backup.DatabaseRef{
					{Name: "alice_one", Engine: "postgresql", Username: "alice_one", Password: "p"},
					{Name: "alice_two", Engine: "postgresql", Username: "alice_two", Password: "p"},
				},
			}, "snap-1")
			require.Error(t, err)
			assert.Equal(t, "db_reload", step)
			assert.Empty(t, filterPrefix(rootCommands(mock), "sudo "), "all archive preparation must finish before any DROP")
			for _, path := range lists {
				assert.NoFileExists(t, path, "preflight failure must clean every prepared restore list")
			}
		})
	}
}

func TestDatabaseClientDiagnosticsDoNotExposeSecrets(t *testing.T) {
	for _, phase := range []string{"dump", "probe", "list", "validate", "reload"} {
		for _, engine := range []string{"mariadb", "postgresql"} {
			if engine == "mariadb" && (phase == "list" || phase == "validate") {
				continue
			}
			t.Run(engine+"/"+phase, func(t *testing.T) {
				r, mock, clients, stage := newRecordingRunner(t)
				var messages []string
				r.WithProgressReporter(func(e backup.ProgressEvent) { messages = append(messages, e.Message) })
				mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
					if args[0] == "restore" {
						writeRestoredDump(t, resticTarget(t, args), stage, "alice", engine, "alice_db", []byte("PGDMP archive"))
					}
					return resticBackupOK(args)
				}))
				mock.Register("sudo", platform.CmdResult{}, nil)
				mock.Register("mariadb", platform.CmdResult{}, nil)
				clients.respond = func(call clientCall, spec tenantcmd.Spec) (string, string, error) {
					isList := call.has("--list")
					isDump := call.Command == "pg_dump" || call.Command == "mariadb-dump"
					isValidate := call.has("--file=-")
					isProbe := !isDump && spec.Stdin == nil
					if (phase == "dump" && isDump) || (phase == "probe" && isProbe) || (phase == "list" && isList) || (phase == "validate" && isValidate) || (phase == "reload" && !isList && !isProbe && !isDump && !isValidate) {
						return "", "ERROR: tenant-secret; failing SQL contains private-row-value", errors.New("exit status 1")
					}
					return "", "", nil
				}
				tenant := backup.TenantSpec{ID: "tenant-1", Username: "alice", Databases: []backup.DatabaseRef{
					{Name: "alice_db", Engine: engine, Username: "alice_db", Password: "tenant-secret"},
				}}
				var err error
				if phase == "dump" {
					_, _, err = r.Backup(context.Background(), tenant)
				} else {
					_, err = r.Restore(context.Background(), tenant, "snap-1")
				}
				require.Error(t, err)
				assert.Contains(t, err.Error(), "exit status 1")
				for _, output := range append(messages, err.Error()) {
					assert.NotContains(t, output, "tenant-secret")
					assert.NotContains(t, output, "private-row-value")
				}
			})
		}
	}
}

func TestBackupRefusesWhenTheTenantAccountCannotBeResolved(t *testing.T) {
	r, mock, clients, _ := newRecordingRunner(t)
	r.WithDatabaseClientsForTest(func(string) (*tenantcmd.Credential, error) {
		return nil, errors.New("no such account")
	}, nil)
	mock.RegisterFunc("restic", withRestoreSize(resticBackupOK))
	_, step, err := r.Backup(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_db", Engine: "mariadb", Username: "alice_db", Password: "p"}},
	})
	require.Error(t, err)
	assert.Equal(t, "dump", step)
	assert.Empty(t, clients.snapshot())
	assert.Empty(t, filterPrefix(rootCommands(mock), "mariadb"), "an unresolved account must not fall back to a root dump")
}

// TestDatabaseClientsDropPrivilegeThroughTheRealLauncher runs the runner with
// the production launcher against stand-in clients that fail unless they run
// unprivileged with a clean environment. Under a root test run (CI) this is
// the proof that the drop happens; unprivileged, it still proves the
// environment and the argument shape reach real processes.
func TestDatabaseClientsDropPrivilegeThroughTheRealLauncher(t *testing.T) {
	bin := clientScriptDir(t)
	for _, command := range []string{"mariadb", "mariadb-dump", "pg_dump", "pg_restore", "psql"} {
		writeClientScript(t, filepath.Join(bin, command), `#!/bin/sh
if [ "$(id -u)" = 0 ]; then
    echo "$0 is still root" >&2
    exit 15
fi
if [ -n "${PHPANEL_BOOTSTRAP__TOKEN+x}" ] || [ -n "${RESTIC_PASSWORD+x}" ]; then
    echo 'agent environment leaked to client' >&2
    exit 12
fi
case "$0" in
    *mariadb*) test "$MYSQL_PWD" = tenant-secret && test -z "${PGPASSWORD+x}" || exit 13 ;;
    *pg_restore)
        test -z "${PGPASSWORD+x}" || test "$PGPASSWORD" = tenant-secret || exit 14
        for arg in "$@"; do
            case "$arg" in
                --list) printf '215; 1259 16386 TABLE public t alice_pg\n'; exit 0 ;;
                --use-list=*) cat "${arg#--use-list=}" >/dev/null || exit 16 ;;
            esac
        done ;;
    *) test "$PGPASSWORD" = tenant-secret && test -z "${MYSQL_PWD+x}" || exit 14 ;;
esac
case "$0" in
    *-dump|*pg_dump) printf 'PGDMP from %s\n' "$0" ;;
    *) cat >/dev/null ;;
esac
`)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PHPANEL_BOOTSTRAP__TOKEN", "agent-only-token")
	t.Setenv("RESTIC_PASSWORD", "agent-restic-password")

	cred := tenantAccount
	if os.Geteuid() != 0 {
		cred = nil
	}
	for _, engine := range []string{"mariadb", "postgresql"} {
		t.Run(engine, func(t *testing.T) {
			cfg, mock, stage := fixture(t)
			r := backup.NewRunner(cfg, mock, stage).WithDatabaseClientsForTest(func(string) (*tenantcmd.Credential, error) {
				return cred, nil
			}, nil)
			db := backup.DatabaseRef{Name: "alice_db", Engine: engine, Username: "alice_db", Password: "tenant-secret"}
			var snapshot []byte
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "backup":
					body, err := os.ReadFile(filepath.Join(stage, "alice", "db-"+engine+"-alice_db.sql")) // #nosec G304 -- test stage path
					require.NoError(t, err)
					snapshot = body
					return resticBackupOK(args)
				case "restore":
					writeRestoredDump(t, resticTarget(t, args), stage, "alice", engine, "alice_db", snapshot)
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("mariadb", platform.CmdResult{}, nil)
			mock.Register("sudo", platform.CmdResult{}, nil)
			spec := backup.TenantSpec{ID: "tenant-1", Username: "alice", Databases: []backup.DatabaseRef{db}}

			_, step, err := r.Backup(context.Background(), spec)
			require.NoError(t, err, "step=%s", step)
			require.NotEmpty(t, snapshot, "the dropped dump client wrote through the agent's descriptor")
			step, err = r.Restore(context.Background(), spec, "snap-1")
			require.NoError(t, err, "step=%s", step)
		})
	}
}

func filterPrefix(in []string, prefix string) []string {
	var out []string
	for _, s := range in {
		if strings.HasPrefix(s, prefix) {
			out = append(out, s)
		}
	}
	return out
}

// clientScriptDir holds stand-in clients. It must stay traversable after the
// client drops uid; t.TempDir's parent is root-only when the suite runs as
// root in CI.
func clientScriptDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phpanel-backup-client-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0o755)) // #nosec G302 -- stand-in clients must be reachable after the uid drop
	return dir
}

func writeClientScript(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), 0o755)) // #nosec G306 -- executable test stand-in
}
