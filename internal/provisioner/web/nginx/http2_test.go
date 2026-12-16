package nginx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

func TestParseNginxVersion(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want nginxVersion
	}{
		{name: "ubuntu 24.04", out: "nginx version: nginx/1.24.0 (Ubuntu)\n", want: nginxVersion{1, 24, 0}},
		{name: "debian 13", out: "nginx version: nginx/1.26.3\n", want: nginxVersion{1, 26, 3}},
		{name: "ubuntu 26.04", out: "nginx version: nginx/1.28.0 (Ubuntu)\n", want: nginxVersion{1, 28, 0}},
		{name: "debian 12", out: "nginx version: nginx/1.22.1\n", want: nginxVersion{1, 22, 1}},
		{name: "no trailing newline", out: "nginx version: nginx/1.25.1", want: nginxVersion{1, 25, 1}},
		{
			name: "nginx -V output",
			out: "nginx version: nginx/1.26.3\nbuilt with OpenSSL 3.5.0 8 Apr 2025\n" +
				"TLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g -O2' --prefix=/usr/share/nginx\n",
			want: nginxVersion{1, 26, 3},
		},
		{name: "fork with a fourth component", out: "nginx version: openresty/1.25.3.1\n", want: nginxVersion{1, 25, 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseNginxVersion(tt.out)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseNginxVersionRejectsUnreadableOutput(t *testing.T) {
	for _, out := range []string{
		"",
		"bash: nginx: command not found\n",
		"nginx version:\n",
		"nginx version: nginx\n",
		"nginx version: nginx/\n",
		"nginx version: nginx/1.24\n",
		"nginx version: nginx/1.x.0\n",
		"nginx version: nginx/-1.24.0\n",
		"nginx version: nginx/1.24.0beta\n",
	} {
		t.Run(out, func(t *testing.T) {
			_, err := parseNginxVersion(out)
			assert.Error(t, err)
		})
	}
}

// TestDetectHTTP2Syntax reads the release from `nginx -v`, which nginx
// prints on stderr. The detected release wins over the platform's packaged
// one, so each case names a platform whose fallback would pick the other form.
func TestDetectHTTP2Syntax(t *testing.T) {
	tests := []struct {
		name     string
		stderr   string
		platform string
		legacy   bool
	}{
		{name: "1.24.0 predates the directive", stderr: "nginx version: nginx/1.24.0 (Ubuntu)\n", platform: "debian-13", legacy: true},
		{name: "1.25.0 predates the directive", stderr: "nginx version: nginx/1.25.0\n", platform: "ubuntu-26.04", legacy: true},
		{name: "1.25.1 has the directive", stderr: "nginx version: nginx/1.25.1\n", platform: "ubuntu-24.04", legacy: false},
		{name: "1.26.3 has the directive", stderr: "nginx version: nginx/1.26.3\n", platform: "ubuntu-24.04", legacy: false},
		{name: "2.0.0 has the directive", stderr: "nginx version: nginx/2.0.0\n", platform: "ubuntu-24.04", legacy: false},
		{name: "old nginx without a detected platform", stderr: "nginx version: nginx/1.24.0\n", legacy: true},
		{name: "new nginx without a detected platform", stderr: "nginx version: nginx/1.26.3\n", legacy: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Start from the other form so the assertion proves detection set it.
			SetLegacyHTTP2(t, !tt.legacy)
			exec := platform.NewMockExecutor()
			exec.Register("nginx", platform.CmdResult{Stderr: tt.stderr}, nil)

			DetectHTTP2Syntax(context.Background(), exec, tt.platform)

			assert.Equal(t, tt.legacy, LegacyHTTP2())
			history := exec.History()
			require.Len(t, history, 1)
			assert.Equal(t, "nginx", history[0].Command)
			assert.Equal(t, []string{"-v"}, history[0].Args)
		})
	}
}

// An unreadable version does not prove the host uses its distribution's
// nginx package. Use the compatible listen parameter even on a platform
// that normally packages a newer nginx, including after a successful probe.
func TestDetectHTTP2SyntaxFallsBackToCompatibleSyntax(t *testing.T) {
	failures := map[string]func(*platform.MockExecutor){
		"nginx missing": func(m *platform.MockExecutor) {
			m.Register("nginx", platform.CmdResult{}, errors.New(`exec: "nginx": executable file not found in $PATH`))
		},
		"nginx -v fails": func(m *platform.MockExecutor) {
			m.Register("nginx", platform.CmdResult{ExitCode: 1, Stderr: "nginx: [alert] could not open error log file\n"}, nil)
		},
		"unreadable version": func(m *platform.MockExecutor) {
			m.Register("nginx", platform.CmdResult{Stderr: "nginx: invalid option: \"v\"\n"}, nil)
		},
	}
	for failure, register := range failures {
		for _, platformName := range []string{"ubuntu-24.04", "debian-13", "debian-13.0", "ubuntu-26.04", "almalinux-10.0", ""} {
			t.Run(failure+"/"+platformName, func(t *testing.T) {
				SetLegacyHTTP2(t, false)
				exec := platform.NewMockExecutor()
				register(exec)

				DetectHTTP2Syntax(context.Background(), exec, platformName)

				assert.True(t, LegacyHTTP2())
				assert.Equal(t, "    listen 443 ssl http2;", TLSListen(LegacyHTTP2(), "443"))
			})
		}
	}
}

// TestDetectHTTP2SyntaxReplacesEarlierResult: detection is not sticky. A
// run after nginx was upgraded must switch the form to the new release.
func TestDetectHTTP2SyntaxReplacesEarlierResult(t *testing.T) {
	SetLegacyHTTP2(t, false)
	exec := platform.NewMockExecutor()
	exec.Register("nginx", platform.CmdResult{Stderr: "nginx version: nginx/1.24.0 (Ubuntu)\n"}, nil)
	DetectHTTP2Syntax(context.Background(), exec, "ubuntu-24.04")
	require.True(t, LegacyHTTP2())

	exec.Register("nginx", platform.CmdResult{Stderr: "nginx version: nginx/1.26.3\n"}, nil)
	DetectHTTP2Syntax(context.Background(), exec, "ubuntu-24.04")
	assert.False(t, LegacyHTTP2())
}

// Before 1.21.1 nginx let control bytes of an address through, and a
// redirect sends what followed its prefix back to the browser.
func TestServesStaticSites(t *testing.T) {
	SetLegacyHTTP2(t, false)
	t.Cleanup(func() { staticSitesSafe.Store(false) })
	for _, tt := range []struct {
		name string
		res  platform.CmdResult
		err  error
		want bool
	}{
		{name: "1.18.0", res: platform.CmdResult{Stderr: "nginx version: nginx/1.18.0 (Ubuntu)\n"}},
		{name: "1.21.0", res: platform.CmdResult{Stderr: "nginx version: nginx/1.21.0\n"}},
		{name: "1.21.1", res: platform.CmdResult{Stderr: "nginx version: nginx/1.21.1\n"}, want: true},
		{name: "1.22.1", res: platform.CmdResult{Stderr: "nginx version: nginx/1.22.1\n"}, want: true},
		{name: "2.0.0", res: platform.CmdResult{Stderr: "nginx version: nginx/2.0.0\n"}, want: true},
		{name: "unreadable version", res: platform.CmdResult{Stderr: "nginx: invalid option\n"}},
		{name: "no nginx", err: errors.New("executable file not found")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Start from the other answer so the assertion proves detection set it.
			staticSitesSafe.Store(!tt.want)
			exec := platform.NewMockExecutor()
			exec.Register("nginx", tt.res, tt.err)
			DetectHTTP2Syntax(context.Background(), exec, "debian-12")
			assert.Equal(t, tt.want, ServesStaticSites())
			assert.Equal(t, tt.want, CheckStaticSites(context.Background(), exec) == nil)
		})
	}
}

// TestTLSListen: the listen parameter goes on every listen line, while the
// standalone directive is a server-level setting that nginx rejects when
// repeated, so it appears once per block.
func TestTLSListen(t *testing.T) {
	assert.Equal(t, "    listen 443 ssl;\n    http2 on;", TLSListen(false, "443"))
	assert.Equal(t, "    listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;", TLSListen(false, "443", "[::]:443"))
	assert.Equal(t, "    listen 443 ssl http2;", TLSListen(true, "443"))
	assert.Equal(t, "    listen 443 ssl http2;\n    listen [::]:443 ssl http2;", TLSListen(true, "443", "[::]:443"))
}
