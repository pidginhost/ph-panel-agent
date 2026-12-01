package cgexec

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    Request
		wantErr bool
	}{
		{
			name: "valid single-element command",
			args: []string{
				"/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				"alice",
				"--",
				"php /home/alice/cron.php",
			},
			want: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				Username:  "alice",
				Command:   []string{"php /home/alice/cron.php"},
			},
		},
		{
			name: "valid multi-element command (joined by main)",
			args: []string{
				"/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				"alice",
				"--",
				"php",
				"cron.php",
			},
			want: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				Username:  "alice",
				Command:   []string{"php", "cron.php"},
			},
		},
		{
			name:    "missing separator",
			args:    []string{"x", "alice", "php"},
			wantErr: true,
		},
		{
			name:    "wrong separator token",
			args:    []string{"/path", "alice", "::", "php cron.php"},
			wantErr: true,
		},
		{
			name:    "empty command after separator",
			args:    []string{"/path", "alice", "--"},
			wantErr: true,
		},
		{
			name:    "too few args",
			args:    []string{"/path", "alice"},
			wantErr: true,
		},
		{
			name:    "no args",
			args:    nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.args)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestParseKeepsSingleQuotedCommandAsOneElement documents the renderer↔cgexec
// contract: the cron renderer single-quotes the whole tenant command, so the
// outer root shell delivers it after "--" as exactly ONE argv element — even
// when the command contains shell operators. Parse must keep it as a
// single-element Command slice, which main.go then runs verbatim on the inner
// post-drop shell (no re-splitting, no operator interpretation by cgexec).
func TestParseKeepsSingleQuotedCommandAsOneElement(t *testing.T) {
	args := []string{
		"/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
		"alice",
		"--",
		"php cron.php >> /log 2>&1",
	}
	got, err := Parse(args)
	require.NoError(t, err)
	require.Len(t, got.Command, 1, "single-quoted command must arrive as one argv element")
	assert.Equal(t, "php cron.php >> /log 2>&1", got.Command[0])
}

func TestValidate(t *testing.T) {
	const base = "/sys/fs/cgroup/phpanel"

	tests := []struct {
		name    string
		req     Request
		wantErr bool
	}{
		{
			name: "valid alice",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				Username:  "alice",
				Command:   []string{"php cron.php"},
			},
		},
		{
			name: "valid username with underscore and digits",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-app_01/cgroup.procs",
				Username:  "app_01",
				Command:   []string{"true"},
			},
		},
		{
			name: "username with shell metacharacters",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				Username:  "bad;rm -rf",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "username with slash",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs",
				Username:  "a/b",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		// Regression guard: Go regexp `$` is end-of-text (no (?m) flag),
		// so a trailing/embedded newline or NUL must NOT satisfy usernameRE.
		// A future change that reopened this (e.g. adding (?m)) fails here.
		{
			name: "username with trailing newline",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice\n/cgroup.procs",
				Username:  "alice\n",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "username with embedded newline",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice\nbad/cgroup.procs",
				Username:  "alice\nbad",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "username with NUL byte",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice\x00/cgroup.procs",
				Username:  "alice\x00",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "empty username",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-/cgroup.procs",
				Username:  "",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "leading hyphen username",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant--leading/cgroup.procs",
				Username:  "-leading",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "username too long",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cgroup.procs",
				Username:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 33 chars (1 + 32)
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "path points at a different tenant than username",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-bob/cgroup.procs",
				Username:  "alice",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "path traversal escaping the base",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/../../../../etc/passwd",
				Username:  "alice",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "arbitrary file path",
			req: Request{
				ProcsPath: "/etc/passwd",
				Username:  "alice",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "path missing cgroup.procs leaf",
			req: Request{
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice",
				Username:  "alice",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
		{
			name: "path with prefix-match bypass attempt",
			req: Request{
				// Not equal to the cleaned expected path; a prefix match would
				// wrongly accept this. Exact match must reject it.
				ProcsPath: "/sys/fs/cgroup/phpanel/tenant-alice/cgroup.procs.evil",
				Username:  "alice",
				Command:   []string{"true"},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.req, base)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}
