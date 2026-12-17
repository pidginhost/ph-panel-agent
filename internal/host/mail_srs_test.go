package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostsrsdMajor(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   int
	}{
		{"ii 1.10-2.2", 1},
		{"ii 1.10-2.1build1", 1},
		{"ii 2.0.11-1", 2},
		{"ii 1:2.4.1-1~bpo13+1", 2},
		{"rc 1.10-2.2", 0},
		{"ii 3.0.0-1", 0},
		{"ii ", 0},
		{"", 0},
		{"dpkg-query: no packages found matching postsrsd", 0},
	} {
		assert.Equal(t, tc.want, postsrsdMajor(tc.status), tc.status)
	}
}

func TestPostsrsdConfigNamesTheNodeAsSRSDomain(t *testing.T) {
	v1Path, v1 := postsrsdConfig(1, "mx1.example.net")
	assert.Equal(t, postsrsdV1ConfigFile, v1Path)
	for _, want := range []string{
		`SRS_DOMAIN="mx1.example.net"`,
		`SRS_SECRET="/etc/postsrsd.secret"`,
		`SRS_LISTEN_ADDR="127.0.0.1"`,
		`SRS_FORWARD_PORT="10001"`,
		`SRS_REVERSE_PORT="10002"`,
		`SRS_EXCLUDE_DOMAINS=""`,
		`RUN_AS="postsrsd"`,
	} {
		assert.Contains(t, v1, want+"\n")
	}

	v2Path, v2 := postsrsdConfig(2, "mx1.example.net")
	assert.Equal(t, postsrsdV2ConfigFile, v2Path)
	for _, want := range []string{
		`srs-domain = "mx1.example.net"`,
		// 2.0 rewrites its own domain unless it is listed as local.
		`domains = { "mx1.example.net" }`,
		`secrets-file = "/etc/postsrsd.secret"`,
		`socketmap = unix:/var/spool/postfix/srs`,
		`original-envelope = embedded`,
		`unprivileged-user = "postsrsd"`,
	} {
		assert.Contains(t, v2, want+"\n")
	}
}

func TestSRSPostfixSettingsRewriteEnvelopesOnly(t *testing.T) {
	v1 := srsPostfixSettings(srsMapsFor(1))
	assert.Equal(t, [][2]string{
		{"sender_canonical_maps", "regexp:/etc/phpanel/mail/srs_exclude, tcp:127.0.0.1:10001"},
		{"sender_canonical_classes", "envelope_sender"},
		{"recipient_canonical_maps", "tcp:127.0.0.1:10002"},
		{"recipient_canonical_classes", "envelope_recipient"},
		{"lmtp_generic_maps", "tcp:127.0.0.1:10002"},
	}, v1)

	v2 := srsPostfixSettings(srsMapsFor(2))
	assert.Equal(t, "regexp:/etc/phpanel/mail/srs_exclude, socketmap:unix:srs:forward", v2[0][1])
	assert.Equal(t, "socketmap:unix:srs:reverse", v2[2][1])
	assert.Equal(t, "socketmap:unix:srs:reverse", v2[4][1])
	for i, kv := range v1 {
		assert.Equal(t, srsPostfixKeys[i], kv[0])
	}
}

// Bootstrap creates the exclusion table before main.cf names it. It is a
// regexp table, so there is no database to compile.
func TestSRSExcludeIsCreatedNotCompiled(t *testing.T) {
	assert.Contains(t, mailMapSourceFiles(), srsExcludeMap)
	assert.NotContains(t, postfixHashMaps(), srsExcludeMap)
}

type srsFake struct {
	calls    [][]string
	version  string
	hostname string
	probe    func(attempt int) ([]byte, error)
	probes   int
	failOn   string
}

func (f *srsFake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	joined := strings.Join(call, " ")
	if f.failOn != "" && strings.HasPrefix(joined, f.failOn) {
		return []byte("boom"), errors.New("exit status 1")
	}
	switch {
	case name == "dpkg-query":
		if f.version == "" {
			return []byte("dpkg-query: no packages found matching postsrsd"), errors.New("exit status 1")
		}
		return []byte(f.version), nil
	case name == "postconf" && len(args) == 2 && args[0] == "-h" && args[1] == "myhostname":
		return []byte(f.hostname + "\n"), nil
	case name == "postmap" && args[0] == "-q":
		f.probes++
		return f.probe(f.probes)
	}
	return nil, nil
}

func (f *srsFake) commands() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, strings.Join(c, " "))
	}
	return out
}

func withSRSFake(t *testing.T, f *srsFake) {
	t.Helper()
	dir := t.TempDir()
	origCmd, origPaths, origDelay := hostCommandOutput, srsFiles, srsProbeDelay
	hostCommandOutput = f.run
	srsFiles = srsPaths{
		keyFile:  filepath.Join(dir, "postsrsd.secret"),
		v1Config: filepath.Join(dir, "default-postsrsd"),
		v2Config: filepath.Join(dir, "postsrsd.conf"),
		dropIn:   filepath.Join(dir, "postsrsd.service.d", "phpanel.conf"),
	}
	srsProbeDelay = 0
	t.Cleanup(func() { hostCommandOutput, srsFiles, srsProbeDelay = origCmd, origPaths, origDelay })
}

func srsOK(int) ([]byte, error) {
	return []byte("SRS0=HHHH=TT=example.org=probe@mx1.example.net\n"), nil
}

func indexOf(cmds []string, prefix string) int {
	for i, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

// main.cf points at postsrsd only once a lookup through it has worked, so a
// daemon that cannot start never stalls inbound mail on lookup failures.
func TestEnsureSRSEnablesRewritingAfterAWorkingLookup(t *testing.T) {
	f := &srsFake{version: "ii 1.10-2.2", hostname: "MX1.example.net", probe: srsOK}
	withSRSFake(t, f)

	require.NoError(t, ensureSRS(context.Background()))

	cmds := f.commands()
	probe := indexOf(cmds, "postmap -q probe@example.org tcp:127.0.0.1:10001")
	set := indexOf(cmds, "postconf -e sender_canonical_maps=")
	require.NotEqual(t, -1, probe, cmds)
	require.NotEqual(t, -1, set, cmds)
	assert.Less(t, probe, set)
	assert.Less(t, indexOf(cmds, "systemctl enable postsrsd"), probe)
	assert.NotEqual(t, -1, indexOf(cmds, "systemctl restart postsrsd"), "a new config is loaded by a restart")
	assert.Equal(t, -1, indexOf(cmds, "postconf -X"))
	assert.Contains(t, cmds[set], "recipient_canonical_maps=tcp:127.0.0.1:10002")
	assert.Contains(t, cmds[set], "lmtp_generic_maps=tcp:127.0.0.1:10002")

	body, err := os.ReadFile(srsFiles.v1Config)
	require.NoError(t, err)
	assert.Contains(t, string(body), `SRS_DOMAIN="mx1.example.net"`)
	assert.NoFileExists(t, srsFiles.v2Config)

	// A second pass with nothing changed starts, never restarts, the daemon.
	f.calls = nil
	require.NoError(t, ensureSRS(context.Background()))
	assert.Equal(t, -1, indexOf(f.commands(), "systemctl restart postsrsd"))
	assert.NotEqual(t, -1, indexOf(f.commands(), "systemctl start postsrsd"))
}

func TestEnsureSRSWaitsForTheDaemon(t *testing.T) {
	f := &srsFake{version: "ii 2.0.11-1", hostname: "mx1.example.net", probe: func(n int) ([]byte, error) {
		if n < 3 {
			return []byte("postmap: warning: connect to /var/spool/postfix/srs: No such file"), errors.New("exit status 1")
		}
		return srsOK(n)
	}}
	withSRSFake(t, f)

	require.NoError(t, ensureSRS(context.Background()))
	assert.Equal(t, 3, f.probes)
	cmds := f.commands()
	assert.NotEqual(t, -1, indexOf(cmds, "postmap -q probe@example.org socketmap:unix:/var/spool/postfix/srs:forward"))
	assert.NotEqual(t, -1, indexOf(cmds, "postconf -e sender_canonical_maps=regexp:/etc/phpanel/mail/srs_exclude, socketmap:unix:srs:forward"))
	assert.FileExists(t, srsFiles.v2Config)
}

func TestEnsureSRSWithdrawsRewritingWhenUnavailable(t *testing.T) {
	removeKeys := "postconf -X " + strings.Join(srsPostfixKeys, " ")
	for name, f := range map[string]*srsFake{
		"not installed": {hostname: "mx1.example.net", probe: srsOK},
		"unknown major": {version: "ii 3.0.0-1", hostname: "mx1.example.net", probe: srsOK},
		"bare hostname": {version: "ii 1.10-2.2", hostname: "mx1", probe: srsOK},
		"lookup fails": {version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: func(int) ([]byte, error) {
			return []byte("postmap: fatal"), errors.New("exit status 1")
		}},
		"wrong domain": {version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: func(int) ([]byte, error) {
			return []byte("SRS0=HHHH=TT=example.org=probe@example.org\n"), nil
		}},
		"start fails": {version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: srsOK, failOn: "systemctl restart postsrsd"},
	} {
		t.Run(name, func(t *testing.T) {
			withSRSFake(t, f)
			require.NoError(t, ensureSRS(context.Background()))
			cmds := f.commands()
			assert.Contains(t, cmds, removeKeys)
			assert.Equal(t, -1, indexOf(cmds, "postconf -e"))
		})
	}
}

func TestEnsureSRSReportsAFailedWithdrawal(t *testing.T) {
	f := &srsFake{hostname: "mx1.example.net", probe: srsOK, failOn: "postconf -X"}
	withSRSFake(t, f)
	require.ErrorContains(t, ensureSRS(context.Background()), "postconf -X")
}

func TestEnsurePostsrsdSecret(t *testing.T) {
	withSRSFake(t, &srsFake{})

	require.NoError(t, ensurePostsrsdSecret())
	info, err := os.Stat(srsFiles.keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	first, err := os.ReadFile(srsFiles.keyFile)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(strings.TrimSpace(string(first))), 40)

	// An existing secret is kept: rewriting it would void every SRS
	// address already handed out.
	require.NoError(t, os.Chmod(srsFiles.keyFile, 0o644))
	require.NoError(t, ensurePostsrsdSecret())
	again, err := os.ReadFile(srsFiles.keyFile)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	info, err = os.Stat(srsFiles.keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "a readable secret lets anyone forge bounce addresses")

	require.NoError(t, os.WriteFile(srsFiles.keyFile, []byte("\n"), 0o600))
	require.NoError(t, ensurePostsrsdSecret())
	replaced, err := os.ReadFile(srsFiles.keyFile)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(strings.TrimSpace(string(replaced))), 40)

	require.NoError(t, os.Remove(srsFiles.keyFile))
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	require.NoError(t, os.Symlink(target, srsFiles.keyFile))
	require.ErrorContains(t, ensurePostsrsdSecret(), "symlink")
}
