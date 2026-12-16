package nginx

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// nginxVersion is a release as major, minor, patch.
type nginxVersion [3]int

func (v nginxVersion) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// http2DirectiveSince is the first nginx release with the standalone
// `http2` directive. Older releases reject it as unknown, which fails
// `nginx -t` for the whole host. Newer releases still accept the `http2`
// listen parameter but warn on every config test that it is deprecated.
var http2DirectiveSince = nginxVersion{1, 25, 1}

// legacyHTTP2 records that this host's nginx predates the standalone
// directive. DetectHTTP2Syntax sets it after host bootstrap. Until then,
// and in tests, TLS server blocks use the standalone directive.
var legacyHTTP2 atomic.Bool

// controlBytesRefusedSince is the first nginx release that refuses control
// bytes in an address. Older ones pass them on, and a static site's redirect
// sends what followed its prefix back to the browser.
var controlBytesRefusedSince = nginxVersion{1, 21, 1}

// staticSitesSafe records that this host's nginx is new enough for static
// sites. DetectHTTP2Syntax sets it.
var staticSitesSafe atomic.Bool

// ServesStaticSites reports whether the nginx found by DetectHTTP2Syntax can
// serve static sites; false while its release is not known.
func ServesStaticSites() bool { return staticSitesSafe.Load() }

// CheckStaticSites says why the installed nginx cannot serve static sites, or
// returns nil when it can. Unlike ServesStaticSites it reads the release now.
func CheckStaticSites(ctx context.Context, exec platform.Executor) error {
	version, err := installedNginxVersion(ctx, exec)
	if err != nil {
		return err
	}
	if slices.Compare(version[:], controlBytesRefusedSince[:]) < 0 {
		return fmt.Errorf("nginx %s is too old for static sites; %s or newer is needed", version, controlBytesRefusedSince)
	}
	return nil
}

// LegacyHTTP2 reports whether TLS server blocks on this host enable HTTP/2
// with the `listen ... http2` parameter instead of `http2 on;`.
func LegacyHTTP2() bool { return legacyHTTP2.Load() }

// DetectHTTP2Syntax reads the installed nginx release with `nginx -v` and
// records the HTTP/2 form every TLS server block renders from then on. The
// agent runs it after host bootstrap, which installs and upgrades nginx, so
// vhosts match the binary that loads them. When the release cannot be read,
// use the listen parameter accepted by both old and new HTTP/2-capable nginx
// releases; the OS cannot prove which binary is installed. platformName is
// platform.Platform.String() ("ubuntu-24.04"), used only for diagnostics.
// The same release decides ServesStaticSites; an unknown one does not.
func DetectHTTP2Syntax(ctx context.Context, exec platform.Executor, platformName string) {
	version, err := installedNginxVersion(ctx, exec)
	var legacy bool
	if err != nil {
		legacy = true
		slog.Warn("nginx version unknown; using the compatible HTTP/2 listen parameter",
			"platform", platformName, "listen_http2", legacy, "error", err)
	} else {
		legacy = slices.Compare(version[:], http2DirectiveSince[:]) < 0
		slog.Info("nginx HTTP/2 form selected", "nginx_version", version.String(), "listen_http2", legacy)
	}
	legacyHTTP2.Store(legacy)
	staticSitesSafe.Store(err == nil && slices.Compare(version[:], controlBytesRefusedSince[:]) >= 0)
}

func installedNginxVersion(ctx context.Context, exec platform.Executor) (nginxVersion, error) {
	res, err := exec.Run(ctx, "nginx", "-v")
	if err != nil {
		return nginxVersion{}, fmt.Errorf("run nginx -v: %w", err)
	}
	if res.ExitCode != 0 {
		return nginxVersion{}, fmt.Errorf("nginx -v: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	// nginx prints the version on stderr.
	return parseNginxVersion(res.Stderr + "\n" + res.Stdout)
}

// parseNginxVersion reads the release from `nginx -v` or `nginx -V`
// output, for example "nginx version: nginx/1.24.0 (Ubuntu)".
func parseNginxVersion(out string) (nginxVersion, error) {
	_, rest, ok := strings.Cut(out, "nginx version:")
	fields := strings.Fields(rest)
	if !ok || len(fields) == 0 {
		return nginxVersion{}, fmt.Errorf("no nginx version in %q", strings.TrimSpace(out))
	}
	_, release, _ := strings.Cut(fields[0], "/")
	parts := strings.Split(release, ".")
	if len(parts) < 3 {
		return nginxVersion{}, fmt.Errorf("unrecognized nginx version %q", fields[0])
	}
	var v nginxVersion
	for i := range v {
		n, err := strconv.ParseUint(parts[i], 10, 31)
		if err != nil {
			return nginxVersion{}, fmt.Errorf("unrecognized nginx version %q", fields[0])
		}
		v[i] = int(n)
	}
	return v, nil
}

// TLSListen renders the listen lines of a TLS server block, one per
// address, with HTTP/2 enabled in the given form. The standalone directive
// is a server-level setting that nginx rejects when repeated, so it follows
// the listen lines once.
func TLSListen(legacy bool, addrs ...string) string {
	lines := make([]string, 0, len(addrs)+1)
	for _, addr := range addrs {
		if legacy {
			lines = append(lines, "    listen "+addr+" ssl http2;")
		} else {
			lines = append(lines, "    listen "+addr+" ssl;")
		}
	}
	if !legacy {
		lines = append(lines, "    http2 on;")
	}
	return strings.Join(lines, "\n")
}
