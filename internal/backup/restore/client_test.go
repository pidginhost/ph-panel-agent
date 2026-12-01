package restore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// fixtureStore builds a configured backupcfg.Store so CLIClient
// passes IsConfigured. Mirrors the fixture in
// internal/backup/runner_test.go — duplicated rather than shared
// because the two packages must stay independently testable.
func fixtureStore(t *testing.T) *backupcfg.Store {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "agent-key.pem")
	key := make([]byte, 64)
	_, err := rand.Read(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, key, 0o600))
	machineIDFile := filepath.Join(dir, "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id\n"), 0o644))
	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key"), LegacyAgentKey: keyFile, LegacyMachineID: machineIDFile})
	require.NoError(t, err)
	cfg, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	require.NoError(t, cfg.Set(backupcfg.Settings{
		Enabled:        true,
		S3Endpoint:     "https://s3.test",
		S3Bucket:       "phpanel-test",
		S3Region:       "us-east-1",
		S3AccessKey:    "AKIAEXAMPLE",
		S3SecretKey:    "secret",
		RepoURL:        "s3:s3.test/phpanel-test/node-x",
		RepoPassphrase: "passphrase",
	}))
	return cfg
}

func TestParseSnapshots_FiltersByTenantTag(t *testing.T) {
	body := `[
	  {"id":"longid-a","short_id":"shortA","time":"2026-05-20T10:00:00Z","hostname":"node1","tags":["tenant=tenant-1","retention=daily"]},
	  {"id":"longid-b","short_id":"shortB","time":"2026-05-21T11:00:00Z","hostname":"node1","tags":["tenant=tenant-2","retention=weekly"]},
	  {"id":"longid-c","short_id":"shortC","time":"2026-05-22T12:00:00Z","hostname":"node1","tags":["tenant=tenant-1","retention=monthly"]}
	]`
	got, err := parseSnapshots(body, "tenant-1")
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "shortA", got[0].ID)
	assert.Equal(t, "longid-a", got[0].FullID)
	assert.Equal(t, "shortC", got[1].ID)
	assert.Equal(t, "longid-c", got[1].FullID)
	assert.Equal(t, "node1", got[0].Host)
	assert.Contains(t, got[0].Tags, "tenant=tenant-1")
}

func TestParseSnapshots_EmptyStdoutReturnsNil(t *testing.T) {
	got, err := parseSnapshots("", "tenant-1")
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestParseSnapshots_FallsBackToLongIDWhenShortMissing(t *testing.T) {
	body := `[{"id":"longidonly","time":"2026-05-20T10:00:00Z","hostname":"node1","tags":["tenant=tenant-1"]}]`
	got, err := parseSnapshots(body, "")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "longidonly", got[0].ID)
}

func TestParseSnapshots_RejectsMissingFullID(t *testing.T) {
	body := `[{"short_id":"shortonly","time":"2026-05-20T10:00:00Z","hostname":"node1","tags":["tenant=tenant-1"]}]`
	_, err := parseSnapshots(body, "tenant-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "full snapshot id")
}

func TestParseSnapshots_RejectsAmbiguousTenantScope(t *testing.T) {
	tests := []struct {
		name string
		tags string
	}{
		{name: "different second tenant", tags: `"tenant=tenant-1","tenant=tenant-2"`},
		{name: "duplicate tenant tag", tags: `"tenant=tenant-1","tenant=tenant-1"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := `[{"id":"longid","short_id":"shortid","tags":[` + tt.tags + `]}]`
			got, err := parseSnapshots(body, "tenant-1")
			require.NoError(t, err)
			assert.Empty(t, got, "a snapshot must have exactly one tenant ownership tag")
		})
	}
}

func TestParseSnapshots_RejectsMalformedJSON(t *testing.T) {
	_, err := parseSnapshots("not json", "")
	require.Error(t, err)
}

func TestParseLs_ReturnsDirectChildrenOnly(t *testing.T) {
	// restic --json ls emits one object per line; first line is
	// snapshot metadata, the rest are nodes. The fixture below
	// covers root-level + nested entries to exercise the
	// direct-children filter.
	stream := `{"struct_type":"snapshot","id":"abc","short_id":"abc","time":"2026-05-20T10:00:00Z"}
{"struct_type":"node","name":"home","type":"dir","path":"/home","size":0,"mtime":"2026-05-19T10:00:00Z"}
{"struct_type":"node","name":"alice","type":"dir","path":"/home/alice","size":0,"mtime":"2026-05-19T10:00:00Z"}
{"struct_type":"node","name":"public_html","type":"dir","path":"/home/alice/public_html","size":0,"mtime":"2026-05-19T10:00:00Z"}
{"struct_type":"node","name":"index.html","type":"file","path":"/home/alice/public_html/index.html","size":1234,"mtime":"2026-05-19T10:00:00Z"}
{"struct_type":"node","name":"notes.txt","type":"file","path":"/home/alice/notes.txt","size":42,"mtime":"2026-05-18T10:00:00Z"}
`
	got, err := parseLs(stream, "/home/alice")
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "/home/alice/public_html", got[0].Path)
	assert.True(t, got[0].IsDir)
	assert.Equal(t, int64(0), got[0].Size)
	assert.Equal(t, "/home/alice/notes.txt", got[1].Path)
	assert.False(t, got[1].IsDir)
	assert.Equal(t, int64(42), got[1].Size)
}

func TestParseLs_RootListing(t *testing.T) {
	stream := `{"struct_type":"snapshot","id":"abc"}
{"struct_type":"node","name":"home","type":"dir","path":"/home","size":0,"mtime":"2026-05-19T10:00:00Z"}
{"struct_type":"node","name":"alice","type":"dir","path":"/home/alice","size":0,"mtime":"2026-05-19T10:00:00Z"}
{"struct_type":"node","name":"var","type":"dir","path":"/var","size":0,"mtime":"2026-05-19T10:00:00Z"}
`
	got, err := parseLs(stream, "")
	require.NoError(t, err)
	require.Len(t, got, 2)
	paths := []string{got[0].Path, got[1].Path}
	assert.Contains(t, paths, "/home")
	assert.Contains(t, paths, "/var")
}

func TestParseLs_SkipsMalformedLines(t *testing.T) {
	stream := `garbage
{"struct_type":"node","name":"a","type":"file","path":"/a","size":1,"mtime":"2026-05-19T10:00:00Z"}
{not-json
{"struct_type":"node","name":"b","type":"file","path":"/b","size":2,"mtime":"2026-05-19T10:00:00Z"}
`
	got, err := parseLs(stream, "")
	require.NoError(t, err)
	require.Len(t, got, 2)
}

func TestCLIClient_ListSnapshotsShellsOutWithTenantTag(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
		assert.Equal(t, "snapshots", args[0])
		assert.Contains(t, args, "--json")
		assert.Contains(t, args, "--tag")
		assert.Contains(t, args, "tenant=tenant-1")
		return platform.CmdResult{Stdout: `[{"id":"abc","short_id":"abc","time":"2026-05-20T10:00:00Z","hostname":"node1","tags":["tenant=tenant-1"]}]`}, nil
	}))

	c := NewCLIClient(cfg, mock)
	got, err := c.ListSnapshots(context.Background(), "tenant-1")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "abc", got[0].ID)
}

func TestCLIClient_ListSnapshotsRejectsEmptyTenantID(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)

	_, err := c.ListSnapshots(context.Background(), " \t")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant_id required")
	assert.Empty(t, mock.History())
}

func TestCLIClient_BrowseRequiresSnapshotID(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	_, err := c.Browse(context.Background(), "", "/home")
	require.Error(t, err)
}

func TestCLIClient_BrowseShellsOutAndParses(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
		require.Equal(t, "ls", args[0])
		assert.Contains(t, args, "--json")
		assert.Contains(t, args, "snap-1")
		assert.Contains(t, args, "/home/alice")
		return platform.CmdResult{Stdout: `{"struct_type":"snapshot","id":"snap-1"}
{"struct_type":"node","name":"public_html","type":"dir","path":"/home/alice/public_html","size":0,"mtime":"2026-05-19T10:00:00Z"}
`}, nil
	}))
	c := NewCLIClient(cfg, mock)
	got, err := c.Browse(context.Background(), "snap-1", "/home/alice")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.True(t, got[0].IsDir)
}

func TestCLIClient_RestoreShellsOutWithIncludeAndTarget(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
		if args[0] == "ls" {
			return platform.CmdResult{Stdout: `{"struct_type":"snapshot"}` + "\n"}, nil
		}
		require.Equal(t, "restore", args[0])
		assert.Contains(t, args, "--sparse")
		assert.Contains(t, args, "snap-1")
		assert.Contains(t, args, "--target")
		assert.Contains(t, args, "/tmp/restore")
		// Two --include flags, one per path.
		var includes []string
		for i := range args {
			if args[i] == "--include" && i+1 < len(args) {
				includes = append(includes, args[i+1])
			}
		}
		assert.ElementsMatch(t, []string{"/home/alice/notes.txt", "/home/alice/public_html"}, includes)
		return platform.CmdResult{}, nil
	}))
	c := NewCLIClient(cfg, mock)
	c.stageFree = func(string) (uint64, error) { return 2 << 30, nil }
	require.NoError(t, c.Restore(context.Background(), RestoreSpec{
		SnapshotID: "snap-1",
		Paths:      []string{"/home/alice/notes.txt", "/home/alice/public_html"},
		Target:     "/tmp/restore",
	}))
}

// The selected files are tenant content, and a sparse file declares any
// size. A restore that would not leave the stage reserve free is refused
// before restic writes anything; only the selected paths count.
func TestCLIClient_RestoreRefusesWhatTheStageCannotHold(t *testing.T) {
	listing := `{"struct_type":"snapshot","id":"snap-1"}
{"struct_type":"node","type":"dir","path":"/home/alice/public_html","size":0}
{"struct_type":"node","type":"file","path":"/home/alice/public_html/index.php","size":1000}
{"struct_type":"node","type":"file","path":"/home/alice/public_html/huge.img","size":1099511627776}
{"struct_type":"node","type":"file","path":"/home/alice/notes.txt","size":10}
{"struct_type":"node","type":"file","path":"/home/alice/notes.txt.bak","size":1099511627776}
{"struct_type":"node","type":"file","path":"/home/bob/other","size":1099511627776}
`
	for _, tc := range []struct {
		name      string
		paths     []string
		wantError bool
	}{
		{name: "small file", paths: []string{"/home/alice/notes.txt"}},
		{name: "directory with a huge file", paths: []string{"/home/alice/public_html"}, wantError: true},
		{name: "huge file named directly", paths: []string{"/home/alice/public_html/huge.img"}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			restored := false
			mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "ls":
					assert.Equal(t, []string{"--json", "snap-1"}, args[len(args)-2:])
					return platform.CmdResult{Stdout: listing}, nil
				case "restore":
					restored = true
				}
				return platform.CmdResult{}, nil
			}))
			c := NewCLIClient(fixtureStore(t), mock)
			c.stageFree = func(string) (uint64, error) { return 100 << 30, nil }
			err := c.Restore(context.Background(), RestoreSpec{SnapshotID: "snap-1", Paths: tc.paths, Target: t.TempDir()})
			if tc.wantError {
				require.Error(t, err)
				assert.False(t, restored, "restic restore must not run")
				return
			}
			require.NoError(t, err)
			assert.True(t, restored)
		})
	}
}

func TestCLIClient_RestoreSerializesSpaceAdmission(t *testing.T) {
	firstMock, secondMock := platform.NewMockExecutor(), platform.NewMockExecutor()
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	run := withResticVersion(func(args []string) (platform.CmdResult, error) {
		if args[0] == "ls" {
			return platform.CmdResult{Stdout: `{"struct_type":"node","type":"file","path":"/a","size":10}`}, nil
		}
		if args[0] == "restore" && calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return platform.CmdResult{}, nil
	})
	firstMock.RegisterFunc("restic", run)
	secondMock.RegisterFunc("restic", run)
	cfg := fixtureStore(t)
	first, second := NewCLIClient(cfg, firstMock), NewCLIClient(cfg, secondMock)
	var free atomic.Uint64
	free.Store(backupcfg.StageHeadroomBytes + 10)
	first.stageFree = func(string) (uint64, error) { return free.Load(), nil }
	second.stageFree = first.stageFree
	result := make(chan error, 1)
	go func() {
		result <- first.Restore(t.Context(), RestoreSpec{SnapshotID: "snap-1", Paths: []string{"/a"}, Target: "/stage/first"})
	}()
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := second.Restore(ctx, RestoreSpec{SnapshotID: "snap-2", Paths: []string{"/a"}, Target: "/stage/second"})
	assert.ErrorIs(t, err, context.DeadlineExceeded, "another restore must not admit the same free space")
	free.Store(backupcfg.StageHeadroomBytes)
	close(release)
	require.NoError(t, <-result)
	err = second.Restore(t.Context(), RestoreSpec{SnapshotID: "snap-2", Paths: []string{"/a"}, Target: "/stage/second"})
	require.ErrorContains(t, err, "free")
	assert.Equal(t, int32(1), calls.Load())
}

type streamedListingExecutor struct {
	*platform.MockExecutor
	streamed bool
}

func (e *streamedListingExecutor) RunEnv(ctx context.Context, env []string, command string, args ...string) (platform.CmdResult, error) {
	if args[0] == "ls" {
		return platform.CmdResult{}, errors.New("snapshot listings must not be buffered")
	}
	return e.MockExecutor.RunEnv(ctx, env, command, args...)
}

func (e *streamedListingExecutor) RunEnvStream(_ context.Context, _ []string, out io.Writer, _ string, _ ...string) (platform.StreamResult, error) {
	e.streamed = true
	// Split records across writes, as a subprocess pipe does.
	for range 1000 {
		for _, chunk := range []string{`{"struct_type":"node","type":"file",`, `"path":"/a/file","size":10}`, "\n"} {
			if _, err := io.WriteString(out, chunk); err != nil {
				return platform.StreamResult{}, err
			}
		}
	}
	return platform.StreamResult{}, nil
}

func TestCLIClient_RestoreStreamsSizeListing(t *testing.T) {
	exec := &streamedListingExecutor{MockExecutor: platform.NewMockExecutor()}
	restored := false
	exec.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
		if args[0] == "restore" {
			restored = true
		}
		return platform.CmdResult{}, nil
	}))
	c := NewCLIClient(fixtureStore(t), exec)
	c.stageFree = func(string) (uint64, error) { return backupcfg.StageHeadroomBytes + 9999, nil }
	err := c.Restore(t.Context(), RestoreSpec{SnapshotID: "snap-1", Paths: []string{"/a"}, Target: "/stage"})
	require.ErrorContains(t, err, "free")
	assert.True(t, exec.streamed)
	assert.False(t, restored)
}

func TestCLIClient_RestoreStopsOnInvalidStreamedListing(t *testing.T) {
	for _, listing := range []string{"{", strings.Repeat("x", (1<<20)+1)} {
		t.Run(fmt.Sprint(len(listing)), func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
				assert.Equal(t, "ls", args[0], "invalid listing must not reach restore")
				return platform.CmdResult{Stdout: listing}, nil
			}))
			c := NewCLIClient(fixtureStore(t), mock)
			c.stageFree = func(string) (uint64, error) { return 2 << 30, nil }
			err := c.Restore(t.Context(), RestoreSpec{SnapshotID: "snap-1", Paths: []string{"/a"}, Target: "/stage"})
			require.Error(t, err)
		})
	}
}

func TestIncludedSizeRejectsMalformedNodes(t *testing.T) {
	_, err := includedSize(`{"struct_type":"node","type":"file","path":"/a","size":"big"}`, []string{"/a"})
	require.Error(t, err)
	_, err = includedSize(`{"struct_type":"node","type":"file","path":"/a","size":-1}`, []string{"/a"})
	require.Error(t, err)
	size, err := includedSize("restic banner\n"+`{"struct_type":"node","type":"file","path":"/a/b","size":7}`, []string{"/a/"})
	require.NoError(t, err)
	assert.Equal(t, uint64(7), size)
}

func TestCLIClient_RestoreRejectsEmptyTarget(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Restore(context.Background(), RestoreSpec{SnapshotID: "snap-1"})
	require.Error(t, err)
}

func TestCLIClient_RestoreRejectsEmptyPaths(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Restore(context.Background(), RestoreSpec{SnapshotID: "snap-1", Target: "/tmp/x"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "path")
	assert.Empty(t, mock.History(), "empty path set must not restore an entire snapshot")
}

func TestCLIClient_RestoreRejectsBlankPath(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Restore(context.Background(), RestoreSpec{
		SnapshotID: "snap-1",
		Paths:      []string{"/home/alice/notes.txt", "  "},
		Target:     "/tmp/x",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty path")
	assert.Empty(t, mock.History(), "blank include must not reach restic")
}

func TestCLIClient_RestoreRejectsPatternPath(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Restore(context.Background(), RestoreSpec{
		SnapshotID: "snap-1",
		Paths:      []string{"/home/alice/*"},
		Target:     "/tmp/x",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pattern")
	assert.Empty(t, mock.History(), "pattern include must not reach restic")
}

func TestCLIClient_RejectsCallsWhenNotConfigured(t *testing.T) {
	cfg := fixtureStore(t)
	require.NoError(t, cfg.Set(backupcfg.Settings{Enabled: false}))
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	_, err := c.ListSnapshots(context.Background(), "tenant-1")
	require.Error(t, err)
	_, err = c.Browse(context.Background(), "snap-1", "/home")
	require.Error(t, err)
	err = c.Restore(context.Background(), RestoreSpec{
		SnapshotID: "snap-1",
		Paths:      []string{"/home/alice/notes.txt"},
		Target:     "/tmp/x",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not configured")
}

func TestCLIClient_DumpStreamsTarToWriter(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
		require.Equal(t, []string{"dump", "--retry-lock", backupcfg.ResticRetryLock, "--archive", "tar", "snap-1", "/"}, args)
		return platform.CmdResult{Stdout: "tar-payload-bytes"}, nil
	}))
	c := NewCLIClient(cfg, mock)

	var out bytes.Buffer
	require.NoError(t, c.Dump(context.Background(), "snap-1", &out))
	assert.Equal(t, "tar-payload-bytes", out.String())

	// Passphrase must ride in env, never on the command line.
	hist := mock.History()
	require.Len(t, hist, 2, "the version probe, then the dump")
	assert.Equal(t, []string{"version"}, hist[0].Args)
	assert.NotContains(t, hist[1].Args, "passphrase")
	assert.Contains(t, hist[1].Env, "RESTIC_PASSWORD=passphrase")
}

func TestCLIClient_DumpRejectsEmptySnapshotID(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Dump(context.Background(), "", &bytes.Buffer{})
	require.Error(t, err)
	assert.Empty(t, mock.History())
}

func TestCLIClient_DumpRejectsNilWriter(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Dump(context.Background(), "snap-1", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writer required")
	assert.Empty(t, mock.History())
}

func TestCLIClient_DumpSurfacesResticFailure(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "repository not found"}, nil
	})
	c := NewCLIClient(cfg, mock)
	err := c.Dump(context.Background(), "snap-1", &bytes.Buffer{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repository not found")
}

func TestCLIClient_DumpRejectsWhenNotConfigured(t *testing.T) {
	cfg := fixtureStore(t)
	require.NoError(t, cfg.Set(backupcfg.Settings{Enabled: false}))
	mock := platform.NewMockExecutor()
	c := NewCLIClient(cfg, mock)
	err := c.Dump(context.Background(), "snap-1", &bytes.Buffer{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not configured")
	assert.Empty(t, mock.History())
}

func TestCLIClient_ResticCallsWaitForTheRepositoryLock(t *testing.T) {
	cfg := fixtureStore(t)
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", withResticVersion(func(args []string) (platform.CmdResult, error) {
		require.GreaterOrEqual(t, len(args), 3)
		assert.Equal(t, []string{"--retry-lock", backupcfg.ResticRetryLock}, args[1:3], "%s must wait for a prune's lock", args[0])
		if args[0] == "snapshots" {
			return platform.CmdResult{Stdout: "[]"}, nil
		}
		return platform.CmdResult{}, nil
	}))
	c := NewCLIClient(cfg, mock)
	c.stageFree = func(string) (uint64, error) { return 2 << 30, nil }

	_, err := c.ListSnapshots(context.Background(), "tenant-1")
	require.NoError(t, err)
	require.NoError(t, c.Restore(context.Background(), RestoreSpec{
		SnapshotID: "snap-1", Paths: []string{"/home/alice/notes.txt"}, Target: "/tmp/restore",
	}))
	require.NoError(t, c.Dump(context.Background(), "snap-1", &bytes.Buffer{}))
	assert.Len(t, mock.History(), 5, "one version probe for four commands (the restore lists the snapshot first)")
}

// withResticVersion answers the client's one-time `restic version` probe
// with a release that has --retry-lock and passes every other call to fn.
func withResticVersion(fn func([]string) (platform.CmdResult, error)) func([]string) (platform.CmdResult, error) {
	return func(args []string) (platform.CmdResult, error) {
		if len(args) == 1 && args[0] == "version" {
			return platform.CmdResult{Stdout: "restic 0.18.0 compiled with go1.24.4 on linux/amd64\n"}, nil
		}
		return fn(args)
	}
}
