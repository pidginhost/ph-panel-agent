package host

import (
	"bytes"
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
		{"hi 1.10-2.2", 1},
		{"iiR 1.10-2.2", 0},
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
		`socketmap = unix:/var/spool/postfix/phpanel-srs/srs`,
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
	assert.Equal(t, "regexp:/etc/phpanel/mail/srs_exclude, socketmap:unix:phpanel-srs/srs:forward", v2[0][1])
	assert.Equal(t, "socketmap:unix:phpanel-srs/srs:reverse", v2[2][1])
	assert.Equal(t, "socketmap:unix:phpanel-srs/srs:reverse", v2[4][1])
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
	reverse  string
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
		if strings.HasPrefix(strings.ToLower(args[1]), "srs0") {
			if f.reverse != "" {
				return []byte(f.reverse), nil
			}
			return []byte("probe@example.org\n"), nil
		}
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
	require.NoError(t, os.WriteFile(filepath.Join(dir, loginSendersMap), []byte("alpha\talpha,@alpha.example\n"), 0600))
	origCmd, origPaths, origDelay := srsCommand, srsFiles, srsProbeDelay
	srsCommand = f.run
	srsFiles = srsPaths{
		mailDir:  dir,
		keyFile:  filepath.Join(dir, "postsrsd.secret"),
		v1Config: filepath.Join(dir, "default-postsrsd"),
		v2Config: filepath.Join(dir, "postsrsd.conf"),
		dropIn:   filepath.Join(dir, "postsrsd.service.d", "phpanel.conf"),
	}
	srsProbeDelay = 0
	t.Cleanup(func() { srsCommand, srsFiles, srsProbeDelay = origCmd, origPaths, origDelay })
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
	reverse := indexOf(cmds, "postmap -q SRS0=HHHH=TT=example.org=probe@mx1.example.net tcp:127.0.0.1:10002")
	assert.Less(t, probe, reverse)
	assert.Less(t, reverse, set)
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
			return []byte("postmap: warning: connect to /var/spool/postfix/phpanel-srs/srs: No such file"), errors.New("exit status 1")
		}
		return srsOK(n)
	}}
	withSRSFake(t, f)

	require.NoError(t, ensureSRS(context.Background()))
	assert.Equal(t, 3, f.probes)
	cmds := f.commands()
	assert.NotEqual(t, -1, indexOf(cmds, "postmap -q probe@example.org socketmap:unix:/var/spool/postfix/phpanel-srs/srs:forward"))
	assert.NotEqual(t, -1, indexOf(cmds, "postconf -e sender_canonical_maps=regexp:/etc/phpanel/mail/srs_exclude, socketmap:unix:phpanel-srs/srs:forward"))
	assert.FileExists(t, srsFiles.v2Config)
	unit, err := os.ReadFile(srsFiles.dropIn)
	require.NoError(t, err)
	assert.Contains(t, string(unit), "ExecStartPre=/usr/bin/install -d -o root -g postfix -m 0750 /var/spool/postfix/phpanel-srs")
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
		"bad response": {version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: func(int) ([]byte, error) {
			return []byte("srs0junk@mx1.example.net"), nil
		}},
		"wrong reverse": {version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: srsOK, reverse: "different@example.org"},
		"no reverse":    {version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: srsOK, failOn: "postmap -q SRS0="},
		"IP hostname": {version: "ii 1.10-2.2", hostname: "192.0.2.1", probe: func(int) ([]byte, error) {
			return []byte("SRS0=HHHH=TT=example.org=probe@192.0.2.1"), nil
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

	changed, err := ensurePostsrsdSecret()
	require.NoError(t, err)
	assert.True(t, changed)
	info, err := os.Stat(srsFiles.keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	first, err := os.ReadFile(srsFiles.keyFile)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(strings.TrimSpace(string(first))), 40)

	// An existing secret is kept: rewriting it would void every SRS
	// address already handed out.
	require.NoError(t, os.Chmod(srsFiles.keyFile, 0o644))
	changed, err = ensurePostsrsdSecret()
	require.NoError(t, err)
	assert.False(t, changed)
	again, err := os.ReadFile(srsFiles.keyFile)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(first, again), "must preserve the signing secret")
	info, err = os.Stat(srsFiles.keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "a readable secret lets anyone forge bounce addresses")

	require.NoError(t, os.WriteFile(srsFiles.keyFile, []byte("\n"), 0o600))
	changed, err = ensurePostsrsdSecret()
	require.NoError(t, err)
	assert.True(t, changed)
	replaced, err := os.ReadFile(srsFiles.keyFile)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(strings.TrimSpace(string(replaced))), 40)

	require.NoError(t, os.Remove(srsFiles.keyFile))
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	require.NoError(t, os.Symlink(target, srsFiles.keyFile))
	_, err = ensurePostsrsdSecret()
	require.ErrorContains(t, err, "symlink")
}

func TestSRSBootstrapPreparesExclusionsBeforeTenantReconcile(t *testing.T) {
	f := &srsFake{version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: srsOK}
	withSRSFake(t, f)
	dir := filepath.Dir(srsFiles.keyFile)
	path := filepath.Join(dir, srsExcludeMap)
	require.NoError(t, os.WriteFile(path, nil, 0600))
	require.NoError(t, ensureSRS(context.Background()))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, `/^(.*@alpha\.example)$/ $1`+"\n", string(got))

	require.NoError(t, os.Remove(filepath.Join(dir, loginSendersMap)))
	f.calls = nil
	require.NoError(t, ensureSRS(context.Background()))
	assert.NotEqual(t, -1, indexOf(f.commands(), "postconf -X"))
	assert.Equal(t, -1, indexOf(f.commands(), "postconf -e"))
}

func TestSRSRetriesActivationAfterFailure(t *testing.T) {
	for _, step := range []string{"daemon-reload", "enable postsrsd", "restart postsrsd"} {
		t.Run(step, func(t *testing.T) {
			f := &srsFake{version: "ii 2.0.11-1", hostname: "mx1.example.net", probe: srsOK, failOn: "systemctl " + step}
			withSRSFake(t, f)
			require.NoError(t, ensureSRS(context.Background()))
			require.NotEqual(t, -1, indexOf(f.commands(), "postconf -X"))
			f.calls, f.failOn = nil, ""
			require.NoError(t, ensureSRS(context.Background()))
			assert.Contains(t, f.commands(), "systemctl daemon-reload")
			assert.Contains(t, f.commands(), "systemctl restart postsrsd")
			assert.NotEqual(t, -1, indexOf(f.commands(), "postconf -e"))
		})
	}
}

func TestSRSReloadsRegeneratedSecret(t *testing.T) {
	f := &srsFake{version: "ii 1.10-2.2", hostname: "mx1.example.net", probe: srsOK}
	withSRSFake(t, f)
	require.NoError(t, ensureSRS(context.Background()))
	require.NoError(t, os.Remove(srsFiles.keyFile))
	f.calls = nil
	require.NoError(t, ensureSRS(context.Background()))
	assert.Contains(t, f.commands(), "systemctl restart postsrsd")
}

func TestSRSRejectsUnsafeSecret(t *testing.T) {
	for _, kind := range []string{"hard link", "oversize", "empty first line", "nul"} {
		t.Run(kind, func(t *testing.T) {
			withSRSFake(t, &srsFake{})
			_, err := ensurePostsrsdSecret()
			require.NoError(t, err)
			switch kind {
			case "hard link":
				require.NoError(t, os.Link(srsFiles.keyFile, srsFiles.keyFile+".link"))
			case "oversize":
				require.NoError(t, os.Truncate(srsFiles.keyFile, 1<<20))
			case "empty first line":
				require.NoError(t, os.WriteFile(srsFiles.keyFile, []byte("\ninvalid\n"), 0600))
			case "nul":
				require.NoError(t, os.WriteFile(srsFiles.keyFile, []byte("\x00invalid\n"), 0600))
			}
			_, err = ensurePostsrsdSecret()
			require.Error(t, err)
		})
	}
}

func TestSRSWithdrawsOldMapsAfterFailedUpdate(t *testing.T) {
	f := &srsFake{version: "ii 2.0.11-1", hostname: "mx1.example.net", probe: srsOK, failOn: "postconf -e"}
	withSRSFake(t, f)
	require.ErrorContains(t, ensureSRS(context.Background()), "postconf -e")
	assert.Contains(t, f.commands(), "postconf -X "+strings.Join(srsPostfixKeys, " "))
}

func TestSRSProbeUsesExternalDomain(t *testing.T) {
	f := &srsFake{
		version: "ii 1.10-2.2", hostname: "example.org",
		probe: func(int) ([]byte, error) {
			return []byte("SRS0=HHHH=TT=example.net=probe@example.org"), nil
		},
		reverse: "probe@example.net",
	}
	withSRSFake(t, f)
	require.NoError(t, ensureSRS(context.Background()))
	assert.Contains(t, f.commands(), "postmap -q probe@example.net tcp:127.0.0.1:10001")
	assert.NotEqual(t, -1, indexOf(f.commands(), "postconf -e"))
}

func TestSRSReadsLookupResultsFromStdout(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "postmap"), []byte(`#!/bin/sh
echo "postmap: warning: temporary connection failure" >&2
case "$2" in
probe@example.org) echo "SRS0=HHHH=TT=example.org=probe@mx1.example.net" ;;
SRS0=*) echo "probe@example.org" ;;
*) exit 1 ;;
esac
`), 0700))
	t.Setenv("PATH", dir)
	old := srsProbeDelay
	srsProbeDelay = 0
	t.Cleanup(func() { srsProbeDelay = old })
	require.NoError(t, probePostsrsd(context.Background(), srsMapsFor(1), "mx1.example.net"))
}
