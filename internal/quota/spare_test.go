package quota

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

func TestSpareBytes(t *testing.T) {
	const header = "User,BlockStatus,FileStatus,BlockUsed,BlockSoftLimit,BlockHardLimit,BlockGrace,FileUsed,FileSoftLimit,FileHardLimit,FileGrace\n"
	for _, c := range []struct {
		name    string
		res     platform.CmdResult
		fails   error
		spare   uint64
		limited bool
		err     string
	}{
		{name: "used below", res: platform.CmdResult{Stdout: header + "bob,ok,ok,1,0,2,,1,0,0,\nalice,ok,ok,2048,0,10240,,500,0,0,\n"}, spare: 8192 << 10, limited: true},
		{name: "nothing used", res: platform.CmdResult{Stdout: header + "alice,ok,ok,0,0,10240,,0,0,0,\n"}, spare: 10240 << 10, limited: true},
		{name: "used at", res: platform.CmdResult{Stdout: header + "alice,ok,ok,10240,0,10240,,500,0,0,\n"}, limited: true},
		{name: "used above", res: platform.CmdResult{Stdout: header + "alice,ok,ok,20480,0,10240,,500,0,0,\n"}, limited: true},
		{name: "no limit", res: platform.CmdResult{Stdout: header + "alice,ok,ok,2048,0,0,,500,0,0,\n"}},
		{name: "empty limit", res: platform.CmdResult{Stdout: header + "alice,ok,ok,2048,,,,500,,,\n"}},
		{name: "columns in another order", res: platform.CmdResult{Stdout: "BlockHardLimit,User,BlockUsed\n4,alice,1\n"}, spare: 3 << 10, limited: true},
		{name: "unknown user", res: platform.CmdResult{Stdout: header + "bob,ok,ok,1,0,2,,1,0,0,\n"}, err: "alice"},
		{name: "a number that is no name", res: platform.CmdResult{Stdout: header + "#1001,ok,ok,1,0,2,,1,0,0,\n"}, err: "alice"},
		{name: "damaged number", res: platform.CmdResult{Stdout: header + "alice,ok,ok,x,0,10240,,500,0,0,\n"}, err: "alice"},
		{name: "short row", res: platform.CmdResult{Stdout: header + "alice,ok,ok,1\n"}, err: "alice"},
		{name: "no used column", res: platform.CmdResult{Stdout: "User,BlockHardLimit\nalice,4\n"}, err: "alice"},
		{name: "too large", res: platform.CmdResult{Stdout: header + "alice,ok,ok,0,0,18446744073709551615,,0,0,0,\n"}, err: "overflows"},
		{name: "largest", res: platform.CmdResult{Stdout: header + "alice,ok,ok,1,0,18014398509481984,,0,0,0,\n"}, spare: 18014398509481983 << 10, limited: true},
		{name: "too large by one", res: platform.CmdResult{Stdout: header + "alice,ok,ok,0,0,18014398509481984,,0,0,0,\n"}, err: "overflows"},
		{name: "failed", res: platform.CmdResult{ExitCode: 1, Stderr: "quota not on"}, err: "quota not on"},
		{name: "not run", fails: errExec, err: errExec.Error()},
	} {
		t.Run(c.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("repquota", c.res, c.fails)
			q := NewVFSQuota(exec, "/home")
			q.mountinfoPath = writeMountinfo(t, mountLine("/", "rw,usrquota", "ext4", "/dev/sda1"))
			spare, limited, err := q.SpareBytes(context.Background(), "alice")
			if c.err != "" {
				require.ErrorContains(t, err, c.err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, c.spare, spare)
			assert.Equal(t, c.limited, limited)
			run, ok := recordFor(exec.History(), "repquota")
			require.True(t, ok)
			assert.Equal(t, []string{"-u", "-v", "-O", "csv", "/"}, run.Args, "the disk that holds the homes")
		})
	}
}
