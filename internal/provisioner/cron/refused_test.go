package cron

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// cron drops a whole file over one line it cannot parse, so a job it would
// refuse must not reach the file next to the account's other jobs.
func TestProvisionLeavesOutJobsCronRefuses(t *testing.T) {
	const good = "0 3 * * *"
	provision := func(t *testing.T, p *Provisioner, jobs ...provisioner.CronJobInfo) (string, []string) {
		t.Helper()
		result, err := p.Provision(t.Context(), &provisioner.TenantInfo{Username: "alice", UID: 5001, GID: 5001, CronJobs: jobs})
		require.NoError(t, err)
		body, err := os.ReadFile(filepath.Join(p.cronDir, "phpanel-alice"))
		if !os.IsNotExist(err) {
			require.NoError(t, err)
		}
		return string(body), result.Messages
	}
	newProvisioner := func(t *testing.T) *Provisioner {
		return NewProvisioner(t.TempDir(), "/sys/fs/cgroup/phpanel", "/var/lib/phpanel/bin/phpanel-cgexec")
	}
	job := func(id, schedule, command string) provisioner.CronJobInfo {
		return provisioner.CronJobInfo{ID: id, Schedule: schedule, Command: command, Enabled: true}
	}

	p := newProvisioner(t)
	body, messages := provision(t, p, job("bad", "99 * * * *", "secret-command"), job("good", good, "true"))
	assert.Contains(t, body, good+" root ")
	assert.NotContains(t, body, "secret-command")
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0], "job bad")
	assert.NotContains(t, messages[0], "secret-command", "commands often carry credentials")

	body, messages = provision(t, p, job("bad", "99 * * * *", "true"))
	assert.Empty(t, body, "no job is left, so no file is")
	assert.Len(t, messages, 1)

	// Debian cron reads at most 998 bytes of command, ours included.
	overhead := len(p.commandField("alice", job("x", good, "")))
	fits, over := strings.Repeat("a", 998-overhead), strings.Repeat("b", 999-overhead)
	body, messages = provision(t, p, job("fits", good, fits), job("over", good, over))
	assert.Contains(t, body, fits)
	assert.NotContains(t, body, over)
	assert.Len(t, messages, 1)
	commented := job("comment", good, fits)
	commented.Comment = "x"
	body, _ = provision(t, p, commented)
	assert.Empty(t, body, "the comment is on the same line")

	body, messages = provision(t, newProvisioner(t).WithCronie(), job("long", good, strings.Repeat("b", 4096)))
	assert.Contains(t, body, strings.Repeat("b", 4096), "cronie takes long commands")
	assert.Empty(t, messages)
}

// The verdicts are those of Debian cron 3.0pl1 and cronie 1.5.7, except the
// ones marked stricter, where the daemons disagree or read something else
// than what is written.
func TestScheduleVerdictsMatchCron(t *testing.T) {
	for schedule, valid := range map[string]bool{
		"* * * * *": true, "59 23 31 12 7": true, "*/5 * * * *": true, "*/60 * * * *": true, "*/100 * * * *": true,
		"10-5 * * * *": true, "5-5 * * * *": true, "1-10/3 * * * *": true, "05 * * * *": true, "005 * * * *": true,
		"0 0 1 jan *": true, "0 0 1 JAN *": true, "0 0 1 jan-mar *": true, "0 0 1 jan,3 *": true, "0 0 1 jan-6/2 *": true,
		"0 0 * * mon": true, "0 0 * * Mon-Fri": true, "0 0 * * fri-sun": true, "0 0 * * mon-7": true, "0 0 * * 7-1": true,
		"*,5 * * * *": true, "*/5,10 * * * *": true, "0 0 31 2 *": true, "0 0 */2 */3 *": true, "@daily": true, "@reboot": true,

		"99 * * * *": false, "60 * * * *": false, "0 24 * * *": false, "0 0 0 * *": false, "0 0 32 * *": false,
		"0 0 1 0 *": false, "0 0 1 13 *": false, "0 0 * * 8": false, "*/0 * * * *": false, "5/10 * * * *": false,
		"1-10/0 * * * *": false, "1,,2 * * * *": false, "1,2, * * * *": false, ",1 * * * *": false,
		"0 0 1 January *": false, "0 0 1 jan/2 *": false, "0 0 jan * *": false, "jan * * * *": false, "foo * * * *": false,
		"1- * * * *": false, "1--5 * * * *": false, "*/ * * * *": false, "*/a * * * *": false, "5a * * * *": false,
		"@Daily": false, "* * * *": false, "": false,

		"-5 * * * *": false, "*-5 * * * *": false, "** * * * *": false, "*/5/2 * * * *": false, // stricter
		"1-2-3 * * * *": false, "4294967301 * * * *": false, // stricter
	} {
		assert.Equal(t, valid, validateSchedule(schedule) == nil && scheduleInRange(schedule), "%q", schedule)
	}
}

func TestCronScheduleBoundaries(t *testing.T) {
	for _, schedule := range []string{"0\n0 * * *", "0\r0 * * *", "0\v0 * * *", "0\u00a00 * * *", "@daily\n"} {
		assert.Error(t, validateSchedule(schedule), "%q", schedule)
	}
	assert.NoError(t, validateSchedule("0\t0 * * *"))
	for _, schedule := range []string{"", "1 2 3", "1 2 3 4 5 6", strings.Repeat("0", 1000) + " * * * *", "1-2/2147483647 * * * *"} {
		assert.False(t, scheduleInRange(schedule), "%q", schedule)
	}
	assert.True(t, scheduleInRange(strings.Repeat("0", 999)+" * * * *"))
}

func TestCronieCommandLimit(t *testing.T) {
	p := NewProvisioner(t.TempDir(), "/cg", "/cgexec").WithCronie()
	j := provisioner.CronJobInfo{Schedule: "@daily"}
	j.Command = strings.Repeat("x", 131071-len(p.commandField("alice", j)))
	assert.Empty(t, p.refusedByCron("alice", j))
	j.Command += "x"
	assert.NotEmpty(t, p.refusedByCron("alice", j))
}
