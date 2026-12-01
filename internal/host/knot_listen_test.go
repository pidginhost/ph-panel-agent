package host

import (
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The shipped default knot.conf that the current exact-string match
// was written against.
const knotConfCommentedDefault = `server:
    rundir: "/run/knot"
    user: knot:knot
    automatic-acl: on
    #    listen: [ 127.0.0.1@53, ::1@53 ]

log:
  - target: syslog
`

func TestPatchKnotListen_UncommentsDefault(t *testing.T) {
	out, changed := patchKnotListen(knotConfCommentedDefault, []string{"203.0.113.5@53"})
	assert.True(t, changed)
	assert.Contains(t, out, "listen: [ 203.0.113.5@53 ]")
	assert.NotContains(t, out, "#    listen:")
}

// A newer Knot may ship the commented default with different bytes
// (indentation, addresses, no leading space). The exact-string match
// silently no-ops on these — binding knotd nowhere. The tolerant
// patcher must still uncomment them.
func TestPatchKnotListen_RefreshedCommentForm(t *testing.T) {
	for _, cfg := range []string{
		"server:\n#listen: [ 0.0.0.0@53 ]\n",
		"server:\n  # listen: [ ::1@53 ]\n",
		"server:\n\t#\tlisten: [ 127.0.0.1@53 ]\n",
	} {
		out, changed := patchKnotListen(cfg, []string{"203.0.113.5@53"})
		assert.True(t, changed, "should patch %q", cfg)
		assert.Contains(t, out, "listen: [ 203.0.113.5@53 ]")
		assert.NotRegexp(t, `(?m)^\s*#.*listen:`, out, "no commented listen should remain for %q", cfg)
	}
}

// Idempotent: an already-active listen (agent re-bootstrap, or an
// operator-set binding) must be left untouched.
func TestPatchKnotListen_ActiveListenLeftUntouched(t *testing.T) {
	cfg := "server:\n    listen: [ 198.51.100.9@53 ]\n"
	out, changed := patchKnotListen(cfg, []string{"203.0.113.5@53"})
	assert.False(t, changed)
	assert.Equal(t, cfg, out)
}

// No listen line at all — inject one into the server: section.
func TestPatchKnotListen_InjectsWhenAbsent(t *testing.T) {
	cfg := "server:\n    rundir: \"/run/knot\"\n"
	out, changed := patchKnotListen(cfg, []string{"203.0.113.5@53", "::1@53"})
	assert.True(t, changed)
	assert.Contains(t, out, "listen: [ 203.0.113.5@53, ::1@53 ]")
	// Must land inside the server: section, before the next key.
	assert.Less(t, strings.Index(out, "listen:"), strings.Index(out, "rundir:"))
}

func TestPatchKnotListen_NoBindsIsNoop(t *testing.T) {
	cfg := "server:\n    #listen: [ 127.0.0.1@53 ]\n"
	out, changed := patchKnotListen(cfg, nil)
	assert.False(t, changed)
	assert.Equal(t, cfg, out)
}

func TestPatchKnotListen_OnlyMatchesServerSection(t *testing.T) {
	tests := []struct {
		name        string
		cfg         string
		wantOutside string
	}{
		{
			name: "active control listener does not mask missing server listener",
			cfg: `server:
    rundir: "/run/knot"

control:
    listen: "knot.sock"
`,
			wantOutside: `    listen: "knot.sock"`,
		},
		{
			name: "commented control listener is not replaced",
			cfg: `control:
    # listen: "knot.sock"

server:
    # listen: [ 127.0.0.1@53 ]
`,
			wantOutside: `    # listen: "knot.sock"`,
		},
		{
			name: "active xdp listener does not mask server listener",
			cfg: `server:
    rundir: "/run/knot"

xdp:
    listen: eth0
`,
			wantOutside: "    listen: eth0",
		},
		{
			name: "control-only config gets a server section",
			cfg: `control:
    listen: "knot.sock"
`,
			wantOutside: `    listen: "knot.sock"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, changed := patchKnotListen(tt.cfg, []string{"203.0.113.5@53"})
			require.True(t, changed)
			assert.Contains(t, out, tt.wantOutside)
			assert.Contains(t, out, "server:\n    listen: [ 203.0.113.5@53 ]")
			assert.Equal(t, 1, strings.Count(out, "listen: [ 203.0.113.5@53 ]"))
		})
	}
}

func TestPatchKnotListen_PreservesConfigFormatting(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want string
	}{
		{
			name: "CRLF line endings",
			cfg:  "server:\r\n    # listen: [ 127.0.0.1@53 ]\r\nlog:\r\n    any: info\r\n",
			want: "server:\r\n    listen: [ 203.0.113.5@53 ]\r\nlog:\r\n    any: info\r\n",
		},
		{
			name: "inline server header comment",
			cfg:  "server: # general options\n    rundir: /run/knot\n",
			want: "server: # general options\n    listen: [ 203.0.113.5@53 ]\n    rundir: /run/knot\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, changed := patchKnotListen(tt.cfg, []string{"203.0.113.5@53"})
			require.True(t, changed)
			assert.Equal(t, tt.want, out)
		})
	}
}

// Knot must answer on every address the node's NS hostname can resolve
// to, IPv6 included, but never on link-local addresses such as a BMC's
// USB network interface.
func TestKnotListenIP(t *testing.T) {
	for addr, want := range map[string]bool{
		"203.0.113.5": true,
		"10.0.0.5":    true,
		"2001:db8::2": true,
		"169.254.3.1": false,
		"fe80::1":     false,
		"127.0.0.1":   false,
		"::1":         false,
		"224.0.0.1":   false,
		"ff02::1":     false,
	} {
		assert.Equal(t, want, knotListenIP(net.ParseIP(addr)), addr)
	}
}
