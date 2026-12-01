package cgexec

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// fakeSystem records the privileged calls Run makes, in order, so tests can
// prove what happened before (and whether) the command was executed.
type fakeSystem struct {
	account   Account
	lookupErr error
	attachErr error
	setuidErr error
	// keepRoot simulates a setuid that returns success without changing
	// the real uid.
	keepRoot bool
	uid, gid int
	calls    []string
	execd    string
}

func (f *fakeSystem) LookupAccount(username string) (Account, error) {
	f.calls = append(f.calls, "lookup:"+username)
	return f.account, f.lookupErr
}

func (f *fakeSystem) Getpid() int { return 4242 }

func (f *fakeSystem) AttachCgroup(procsPath string, pid int) error {
	f.calls = append(f.calls, fmt.Sprintf("attach:%s:%d", procsPath, pid))
	return f.attachErr
}

func (f *fakeSystem) Setgroups(gids []int) error {
	f.calls = append(f.calls, fmt.Sprintf("setgroups:%v", gids))
	return nil
}

func (f *fakeSystem) Setgid(gid int) error {
	f.calls = append(f.calls, fmt.Sprintf("setgid:%d", gid))
	f.gid = gid
	return nil
}

func (f *fakeSystem) Setuid(uid int) error {
	f.calls = append(f.calls, fmt.Sprintf("setuid:%d", uid))
	if f.setuidErr != nil {
		return f.setuidErr
	}
	if !f.keepRoot {
		f.uid = uid
	}
	return nil
}

func (f *fakeSystem) Getuid() int { return f.uid }
func (f *fakeSystem) Getgid() int { return f.gid }

func (f *fakeSystem) Exec(command string) error {
	f.calls = append(f.calls, "exec")
	f.execd = command
	return nil
}

func validRequest() Request {
	return Request{
		ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
		Username:  "alice",
		Command:   []string{"php cron.php >> log 2>&1"},
	}
}

var testFloor = platform.TenantIDFloor{UID: 1000, GID: 1000}

func TestRunDropsToTenantThenExecs(t *testing.T) {
	sys := &fakeSystem{account: Account{UID: 5001, GID: 5001, Groups: []int{5001}}}

	require.NoError(t, Run(validRequest(), sys, testFloor.Check))
	assert.Equal(t, []string{
		"lookup:alice",
		"attach:/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs:4242",
		"setgroups:[5001]",
		"setgid:5001",
		"setuid:5001",
		"exec",
	}, sys.calls)
	assert.Equal(t, "php cron.php >> log 2>&1", sys.execd)
}

// The cron line runs cgexec as root and cgexec drops to whatever account the
// username resolves to. A root or system account must be refused before any
// privileged step, whatever name produced it.
func TestRunRefusesRootAndSystemAccounts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		account Account
	}{
		{name: "root", account: Account{UID: 0, GID: 0}},
		{name: "root group", account: Account{UID: 5001, GID: 0}},
		{name: "web server account", account: Account{UID: 33, GID: 33}},
		{name: "one below the uid floor", account: Account{UID: 999, GID: 1000}},
		{name: "one below the gid floor", account: Account{UID: 1000, GID: 999}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := &fakeSystem{account: tc.account}
			err := Run(validRequest(), sys, testFloor.Check)
			require.Error(t, err)
			var exitErr *ExitError
			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, ExitInvalid, exitErr.Code)
			assert.Equal(t, []string{"lookup:alice"}, sys.calls, "nothing privileged may follow a refused account")
		})
	}
}

func TestRunRefusesUnresolvableAccount(t *testing.T) {
	sys := &fakeSystem{lookupErr: errors.New("unknown user alice")}
	err := Run(validRequest(), sys, testFloor.Check)
	require.Error(t, err)
	assert.Equal(t, []string{"lookup:alice"}, sys.calls)
}

func TestRunNeverExecsWhilePrivileged(t *testing.T) {
	t.Run("setuid fails", func(t *testing.T) {
		sys := &fakeSystem{account: Account{UID: 5001, GID: 5001}, setuidErr: errors.New("EPERM")}
		err := Run(validRequest(), sys, testFloor.Check)
		var exitErr *ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, ExitPrivilegeDrop, exitErr.Code)
		assert.NotContains(t, sys.calls, "exec")
	})
	t.Run("setuid leaves root", func(t *testing.T) {
		sys := &fakeSystem{account: Account{UID: 5001, GID: 5001}, keepRoot: true}
		err := Run(validRequest(), sys, testFloor.Check)
		var exitErr *ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, ExitPrivilegeDrop, exitErr.Code)
		assert.NotContains(t, sys.calls, "exec")
	})
}

func TestValidateRefusesReservedUsernames(t *testing.T) {
	for _, name := range []string{"root", "www-data", "mysql", "_rspamd", "systemd-network"} {
		err := Validate(Request{
			ProcsPath: "/sys/fs/cgroup/phpanel/tenant-" + name + "/cgroup.procs",
			Username:  name,
			Command:   []string{"true"},
		}, "/sys/fs/cgroup/phpanel")
		require.Error(t, err, name)
	}
}

// A job whose cgroup attach fails would run with none of the tenant's CPU,
// memory, pids, or IO limits. Run must fail before dropping privileges or
// executing anything.
func TestRunFailsClosedWhenCgroupAttachFails(t *testing.T) {
	sys := &fakeSystem{account: Account{UID: 5001, GID: 5001}, attachErr: errors.New("no such file or directory")}

	err := Run(validRequest(), sys, testFloor.Check)
	require.Error(t, err)
	var exitErr *ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, ExitCgroupAttach, exitErr.Code)
	assert.Equal(t, []string{
		"lookup:alice",
		"attach:/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs:4242",
	}, sys.calls)
}

func TestRunRefusesUnsafeSupplementaryGroups(t *testing.T) {
	for _, gid := range []int{0, 27, 999, -1, 4294967295} {
		t.Run(fmt.Sprint(gid), func(t *testing.T) {
			sys := &fakeSystem{account: Account{UID: 5001, GID: 5001, Groups: []int{5001, gid}}}
			err := Run(validRequest(), sys, testFloor.Check)
			require.Error(t, err)
			assert.Equal(t, []string{"lookup:alice"}, sys.calls)
		})
	}
}
