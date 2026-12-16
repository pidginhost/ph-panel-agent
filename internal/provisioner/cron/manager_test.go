package cron_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	cron "github.com/pidginhost/ph-panel-agent/internal/provisioner/cron"
)

func TestProvisionWritesEnabledJobsToCronDFile(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")

	result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      5001,
		GID:      5001,
		CronJobs: []provisioner.CronJobInfo{
			{ID: "job-2", Schedule: "*/15 * * * *", Command: "/usr/bin/php /home/alice/public_html/poller.php", Comment: "poller", Enabled: true},
			{ID: "job-1", Schedule: "@daily", Command: "/usr/bin/php /home/alice/artisan schedule:run", Comment: "nightly", Enabled: true},
			{ID: "job-3", Schedule: "@hourly", Command: "/usr/bin/php /home/alice/disabled.php", Enabled: false},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	path := filepath.Join(dir, "phpanel-alice")
	body, err := os.ReadFile(path)
	require.NoError(t, err)

	text := string(body)
	assert.Contains(t, text, "# Managed by phpanel-server-agent. Do not edit.")
	assert.Contains(t, text, "SHELL=/bin/bash")
	assert.Contains(t, text, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	assert.Contains(t, text, "@daily root /var/lib/phpanel/bin/phpanel-cgexec /sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs alice -- '/usr/bin/php /home/alice/artisan schedule:run' # nightly")
	assert.Contains(t, text, "*/15 * * * * root /var/lib/phpanel/bin/phpanel-cgexec /sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs alice -- '/usr/bin/php /home/alice/public_html/poller.php' # poller")
	assert.NotContains(t, text, "disabled.php")

	// Tenant commands often carry credentials, and jails see the host /etc.
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// Files written world-readable by earlier agents are tightened on the next
// pass even though their content is already current.
func TestProvisionTightensExistingWorldReadableCronDFile(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      5001,
		GID:      5001,
		CronJobs: []provisioner.CronJobInfo{
			{ID: "job-1", Schedule: "@daily", Command: "/usr/bin/php /home/alice/artisan schedule:run", Enabled: true},
		},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	path := filepath.Join(dir, "phpanel-alice")
	require.NoError(t, os.Chmod(path, 0o644))

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	result, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, result.Changed)
}

func TestRenderCgexecLineFormat(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")

	result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		UID:      5001,
		GID:      5001,
		CronJobs: []provisioner.CronJobInfo{
			{ID: "wp-cron", Schedule: "*/5 * * * *", Command: "php /home/alice/wp-cron.php", Comment: "wp-cron", Enabled: true},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	body, err := os.ReadFile(filepath.Join(dir, "phpanel-alice"))
	require.NoError(t, err)

	const wantLine = "*/5 * * * * root /var/lib/phpanel/bin/phpanel-cgexec /sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs alice -- 'php /home/alice/wp-cron.php' # wp-cron"
	assert.Contains(t, string(body), wantLine)
}

func TestRenderSingleQuotesCommandWithShellOperators(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")

	result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		UID:      5001,
		GID:      5001,
		CronJobs: []provisioner.CronJobInfo{
			{ID: "laravel", Schedule: "* * * * *", Command: "cd /home/alice && php artisan schedule:run >> /home/alice/log 2>&1", Comment: "laravel", Enabled: true},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	body, err := os.ReadFile(filepath.Join(dir, "phpanel-alice"))
	require.NoError(t, err)

	// The whole command — including the &&, >> and 2>&1 operators — must be
	// wrapped in a single pair of single quotes so cron's outer root shell
	// treats it as one opaque literal and does NOT split or interpret the
	// operators. The inner, post-drop, in-cgroup bash -c interprets them.
	const wantLine = "* * * * * root /var/lib/phpanel/bin/phpanel-cgexec /sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs alice -- 'cd /home/alice && php artisan schedule:run >> /home/alice/log 2>&1' # laravel"
	assert.Contains(t, string(body), wantLine)
	// The operators must NOT appear unquoted (i.e. they are not split out as
	// separate cron-line tokens that the root shell would interpret).
	assert.NotContains(t, string(body), "-- cd /home/alice &&")
}

// TestShellSingleQuoteRoundTripsThroughBash proves the core security property
// of the renderer: when a tenant cron command is wrapped by ShellSingleQuote,
// cron's OUTER root shell hands the command to phpanel-cgexec as exactly ONE
// argv element, byte-for-byte identical to the original. If this holds, no
// tenant shell operator (>>, &&, |, ;, $(...), backticks, quotes, whitespace)
// is interpreted by the root, non-cgroup outer shell — they all reach the
// inner, privilege-dropped, in-cgroup `bash -c` intact.
//
// The outer shell is modelled exactly with `bash -c "printf %s <quoted>"`:
// whatever printf emits is the single argument bash delivered to it, so
// comparing stdout to the original command proves the round-trip is lossless.
func TestShellSingleQuoteRoundTripsThroughBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash not available: %v", err)
	}

	cmds := []string{
		"php cron.php >> /home/me/log 2>&1",
		"cd /home/me && php artisan schedule:run",
		"wp eval 'echo hello world'",
		"a | b",
		"echo $(date)",
		"echo `date`",
		"cmd   with   tabs\tand spaces",
		`weird "double" and 'single' quotes`,
		"semis; and; chains",
	}

	for _, cmd := range cmds {
		cmd := cmd
		t.Run(cmd, func(t *testing.T) {
			out, err := exec.Command("bash", "-c", "printf %s "+cron.ShellSingleQuote(cmd)).Output()
			require.NoError(t, err)
			assert.Equal(t, cmd, string(out),
				"single-quoted command must survive the outer shell verbatim as ONE argument")
		})
	}
}

func TestProvisionRemovesCronDFileWhenNoJobsAreEnabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "phpanel-alice")
	require.NoError(t, os.WriteFile(path, []byte("stale"), 0o644))

	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		CronJobs: []provisioner.CronJobInfo{
			{ID: "job-1", Schedule: "@hourly", Command: "/usr/bin/php /home/alice/disabled.php", Enabled: false},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err), "stale cron.d file must be removed when no enabled jobs remain")
}

func TestSuspendAndDeprovisionRemoveCronDFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "phpanel-alice")
	require.NoError(t, os.WriteFile(path, []byte("stale"), 0o644))

	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	_, err := p.Suspend(context.Background(), &provisioner.TenantInfo{Username: "alice"})
	require.NoError(t, err)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))

	require.NoError(t, os.WriteFile(path, []byte("stale"), 0o644))
	_, err = p.Deprovision(context.Background(), &provisioner.TenantInfo{Username: "alice"})
	require.NoError(t, err)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

func TestProvisionRejectsUnsafeCronInput(t *testing.T) {
	p := cron.NewProvisioner(t.TempDir(), "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")

	cases := []struct {
		name   string
		tenant *provisioner.TenantInfo
	}{
		{
			name: "unsafe username",
			tenant: &provisioner.TenantInfo{
				Username: "../alice",
				CronJobs: []provisioner.CronJobInfo{{
					ID: "job-1", Schedule: "@hourly", Command: "true", Enabled: true,
				}},
			},
		},
		{
			name: "newline command",
			tenant: &provisioner.TenantInfo{
				Username: "alice",
				CronJobs: []provisioner.CronJobInfo{{
					ID: "job-1", Schedule: "@hourly", Command: "true\n* * * * root bad", Enabled: true,
				}},
			},
		},
		{
			name: "bad schedule",
			tenant: &provisioner.TenantInfo{
				Username: "alice",
				CronJobs: []provisioner.CronJobInfo{{
					ID: "job-1", Schedule: "* * *", Command: "true", Enabled: true,
				}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.Provision(context.Background(), tc.tenant)
			require.Error(t, err)
			assert.False(t, strings.Contains(err.Error(), "\n"))
		})
	}
}

// Every job line runs phpanel-cgexec as root, which then drops to whatever
// account the username names. The line is only written for an account the
// system stage established this pass: its ids are on the tenant and clear the
// tenant floor, and the name is not a reserved system account.
func TestProvisionRefusesUnestablishedTenantAccount(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	jobs := []provisioner.CronJobInfo{{ID: "job-1", Schedule: "@hourly", Command: "true", Enabled: true}}

	for _, tc := range []struct {
		name     string
		username string
		uid, gid int
	}{
		{name: "identity never resolved", username: "alice"},
		{name: "root identity", username: "alice", uid: 0, gid: 0},
		{name: "system uid", username: "alice", uid: 33, gid: floor.GID},
		{name: "system gid", username: "alice", uid: floor.UID, gid: 42},
		{name: "one below the uid floor", username: "alice", uid: floor.UID - 1, gid: floor.GID},
		{name: "reserved name", username: "root", uid: 5001, gid: 5001},
		{name: "reserved service name", username: "www-data", uid: 5001, gid: 5001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")

			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: tc.username, UID: tc.uid, GID: tc.gid, CronJobs: jobs,
			})
			require.Error(t, err)
			entries, readErr := os.ReadDir(dir)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "no root cron line may be written")
		})
	}
}

// A cron file written for a now-reserved name before the check existed must
// still be removable: teardown only needs a name that is safe in a path.
func TestSuspendAndDeprovisionRemoveReservedNameCronFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "phpanel-root")
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")

	require.NoError(t, os.WriteFile(path, []byte("legacy"), 0o644))
	_, err := p.Suspend(context.Background(), &provisioner.TenantInfo{Username: "root"})
	require.NoError(t, err)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))

	require.NoError(t, os.WriteFile(path, []byte("legacy"), 0o644))
	_, err = p.Deprovision(context.Background(), &provisioner.TenantInfo{Username: "root"})
	require.NoError(t, err)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

// Debian cron also consumes an escape before a backslash; Cronie does not.
// Both parsers matter because the agent supports both daemon families.
// See https://sources.debian.org/src/cron/3.0pl1-197/do_command.c/#L202
// and https://github.com/cronie-crond/cronie/blob/master/src/do_command.c.
func cronCommandField(field string, collapseBackslashes bool) string {
	var out strings.Builder
	escaped := false
	for i := 0; i < len(field); i++ {
		ch := field[i]
		switch {
		case escaped:
			if ch != '%' && (!collapseBackslashes || ch != '\\') {
				out.WriteByte('\\')
			}
			out.WriteByte(ch)
			escaped = false
		case ch == '\\':
			escaped = true
		case ch == '%':
			return out.String()
		default:
			out.WriteByte(ch)
		}
	}
	if escaped {
		out.WriteByte('\\')
	}
	return out.String()
}

// TestRenderKeepsPercentSignsThroughCron proves a tenant command reaches the
// tenant shell intact after cron's % rule: an unescaped % used to end the
// command inside its quotes, so the root shell saw an unterminated quote and
// the job never ran. A command already escaped for crontab (\%) keeps its
// crontab meaning, and a % in the comment cannot cut the line either.
func TestRenderKeepsPercentSignsThroughCron(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash not available: %v", err)
	}
	for _, tc := range []struct {
		name    string
		command string
		want    string
	}{
		{"date format", "date +%Y-%m-%d >> /home/alice/today", "date +%Y-%m-%d >> /home/alice/today"},
		{"escaped percent", `date +\%Y`, "date +%Y"},
		{"quoted percent", "printf '100%%' 'a\\b'", "printf '100%%' 'a\\b'"},
		{"two backslashes before percent", `printf '\\%s' value`, `printf '\\%s' value`},
		{"three backslashes before percent", `printf '\\\%s' value`, `printf '\\%s' value`},
		{"four backslashes before percent", `printf '\\\\%s' value`, `printf '\\\\%s' value`},
		{"five backslashes before percent", `printf '\\\\\%s' value`, `printf '\\\\%s' value`},
		{"adjacent percents", `printf '\\%%\%s' value`, `printf '\\%%%s' value`},
		{"backslashes without percent", `printf '\\n'`, `printf '\\n'`},
		{"trailing backslashes", `echo \\`, `echo \\`},
		{"quote after backslashes", `echo \\' ; exit 37 #`, `echo \\' ; exit 37 #`},
		{"shell expansion", "echo \\% $(printf outer-substitution) `printf outer-backtick`", "echo % $(printf outer-substitution) `printf outer-backtick`"},
		{"non UTF-8 bytes", "echo \xff%\xfe", "echo \xff%\xfe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "alice", UID: 5001, GID: 5001,
				CronJobs: []provisioner.CronJobInfo{{ID: "j", Schedule: "@daily", Command: tc.command, Comment: "50% done", Enabled: true}},
			})
			require.NoError(t, err)
			body, err := os.ReadFile(filepath.Join(dir, "phpanel-alice"))
			require.NoError(t, err)
			var line string
			for _, l := range strings.Split(string(body), "\n") {
				if strings.HasPrefix(l, "@daily root ") {
					line = l
				}
			}
			require.NotEmpty(t, line)
			_, tail, ok := strings.Cut(line, " -- ")
			require.True(t, ok)
			for _, parser := range []struct {
				name                string
				collapseBackslashes bool
			}{
				{name: "cronie"},
				{name: "debian", collapseBackslashes: true},
			} {
				t.Run(parser.name, func(t *testing.T) {
					parsed := cronCommandField(tail, parser.collapseBackslashes)
					assert.True(t, strings.HasSuffix(parsed, " # 50% done"), "cron must retain the whole comment")
					// Counting arguments catches word splitting that concatenated output would hide.
					out, err := exec.Command("bash", "-c", `capture() { printf '%s\n' "$#"; printf '%s' "$1"; }; capture `+parsed).Output()
					require.NoError(t, err, "the root shell must see a complete command: %s", line)
					assert.Equal(t, "1\n"+tc.want, string(out))
				})
			}
		})
	}
}

// TestRenderDiscardsCronMail proves tenant job output is not mailed to
// root: the agent has no tenant contact address, so MAILTO is empty.
func TestRenderDiscardsCronMail(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice", UID: 5001, GID: 5001,
		CronJobs: []provisioner.CronJobInfo{{ID: "j", Schedule: "@daily", Command: "true", Enabled: true}},
	})
	require.NoError(t, err)
	body, err := os.ReadFile(filepath.Join(dir, "phpanel-alice"))
	require.NoError(t, err)
	assert.Contains(t, strings.Split(string(body), "\n"), `MAILTO=""`)
}

func TestProvisionReplacesLinkedCronFile(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	tenant := &provisioner.TenantInfo{
		Username: "alice", UID: 5001, GID: 5001,
		CronJobs: []provisioner.CronJobInfo{{ID: "job", Schedule: "@daily", Command: "true", Enabled: true}},
	}
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	path := filepath.Join(dir, "phpanel-alice")
	link := filepath.Join(dir, ".old")
	require.NoError(t, os.Link(path, link))
	result, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	require.Equal(t, 1, result.Changed)
	old, err := os.Stat(link)
	require.NoError(t, err)
	current, err := os.Stat(path)
	require.NoError(t, err)
	assert.False(t, os.SameFile(old, current))
	result, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Zero(t, result.Changed)
}

func TestRetireInterruptedLegacyCronWrite(t *testing.T) {
	for _, action := range []string{"active", "disabled", "suspend", "deprovision"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
			tenant := &provisioner.TenantInfo{Username: "alice", UID: 5001, GID: 5001}
			apply := p.Provision
			switch action {
			case "active":
				tenant.CronJobs = []provisioner.CronJobInfo{{ID: "one", Schedule: "@daily", Command: "true", Enabled: true}}
				_, err := apply(t.Context(), tenant)
				require.NoError(t, err)
			case "suspend":
				apply = p.Suspend
			case "deprovision":
				apply = p.Deprovision
			}
			path := filepath.Join(dir, "phpanel-alice")
			other := filepath.Join(dir, "phpanel-bob.tmp")
			for _, name := range []string{path + ".tmp", other} {
				require.NoError(t, os.WriteFile(name, []byte("# Managed by phpanel-server-agent. Do not edit.\n"), 0o644))
			}
			result, err := apply(t.Context(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 1, result.Changed)
			assert.NoFileExists(t, path+".tmp")
			assert.FileExists(t, other)
			if action == "active" {
				assert.FileExists(t, path)
			} else {
				assert.NoFileExists(t, path)
			}
			result, err = apply(t.Context(), tenant)
			require.NoError(t, err)
			assert.Zero(t, result.Changed)
		})
	}
}

func TestLegacyCronCleanupFailureStillWithdrawsJob(t *testing.T) {
	dir := t.TempDir()
	p := cron.NewProvisioner(dir, "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	path := filepath.Join(dir, "phpanel-alice")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Mkdir(path+".tmp", 0o700))
	_, err := p.Suspend(t.Context(), &provisioner.TenantInfo{Username: "alice"})
	require.Error(t, err)
	assert.NoFileExists(t, path)
	assert.DirExists(t, path+".tmp")
}
