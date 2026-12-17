package host

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// SRS (Sender Rewriting Scheme): Postfix relays a forwarded message with
// its original envelope sender, which fails SPF at the receiver. postsrsd
// rewrites such a sender to an address on the node's own hostname and
// reverses that address when a bounce comes back.

// srsExcludeMap is a regexp table the mail provisioner fills with every
// sender a tenant may use on this node, each returned unchanged. It
// matches before postsrsd in sender_canonical_maps, so mail from hosted
// domains keeps its sender and its DKIM alignment. A hash map would not:
// Postfix tries the full address in every table before an @domain key.
const srsExcludeMap = "srs_exclude"

// srsPostfixKeys are the main.cf settings the agent owns for SRS, in the
// order srsPostfixSettings returns them.
var srsPostfixKeys = []string{
	"sender_canonical_maps",
	"sender_canonical_classes",
	"recipient_canonical_maps",
	"recipient_canonical_classes",
	"lmtp_generic_maps",
}

// postsrsdUnitDropIn restarts postsrsd 2.x, whose unit has no Restart=;
// 1.x already restarts always. While it is down every Postfix lookup
// through it fails and inbound mail is deferred.
const postsrsdUnitDropIn = `# Managed by phpanel-agent.
[Service]
Restart=on-failure
RestartSec=2s
`

const (
	srsSocketDir         = "phpanel-srs"
	srsSocket            = srsSocketDir + "/srs"
	postfixSpool         = "/var/spool/postfix/"
	postsrsdV1ConfigFile = "/etc/default/postsrsd"
	postsrsdV2ConfigFile = "/etc/postsrsd.conf"
)

type srsPaths struct {
	mailDir string
	// keyFile holds the SRS secret, at the path the distro AppArmor
	// profile lets postsrsd 1.x read; elsewhere an enforcing host denies it.
	keyFile  string
	v1Config string
	v2Config string
	dropIn   string
}

// srsFiles and srsProbeDelay are variables so tests can redirect them.
var (
	srsFiles = srsPaths{
		mailDir:  mailDataDir,
		keyFile:  "/etc/postsrsd.secret",
		v1Config: postsrsdV1ConfigFile,
		v2Config: postsrsdV2ConfigFile,
		dropIn:   "/etc/systemd/system/postsrsd.service.d/phpanel.conf",
	}
	srsProbeDelay = time.Second
)

const srsProbeAttempts = 10

type srsMaps struct {
	// forward and reverse are the tables as main.cf names them.
	forward, reverse string
	// probe is the forward table as postmap reaches it outside the
	// Postfix queue directory.
	probe string
}

// srsMapsFor returns the Postfix tables of a postsrsd major version: 1.x
// serves tcp_table on loopback, 2.x a socketmap in the Postfix spool.
// Debian runs cleanup chrooted in the queue directory, so main.cf names
// the 2.x socket relative to it.
func srsMapsFor(major int) srsMaps {
	if major == 1 {
		forward := "tcp:127.0.0.1:" + strconv.Itoa(platform.SRSForwardPort)
		reverse := "tcp:127.0.0.1:" + strconv.Itoa(platform.SRSReversePort)
		return srsMaps{forward: forward, reverse: reverse, probe: forward}
	}
	return srsMaps{
		forward: "socketmap:unix:" + srsSocket + ":forward",
		reverse: "socketmap:unix:" + srsSocket + ":reverse",
		probe:   "socketmap:unix:" + postfixSpool + srsSocket + ":forward",
	}
}

// srsPostfixSettings rewrites only envelope addresses. The forward table
// rewrites senders not in srs_exclude; the reverse table restores a
// bounce's recipient and, on LMTP delivery to a local mailbox, the
// original Return-Path, so only mail leaving over SMTP carries SRS.
func srsPostfixSettings(m srsMaps) [][2]string {
	return [][2]string{
		{"sender_canonical_maps", "regexp:" + mailDataDir + "/" + srsExcludeMap + ", " + m.forward},
		{"sender_canonical_classes", "envelope_sender"},
		{"recipient_canonical_maps", m.reverse},
		{"recipient_canonical_classes", "envelope_recipient"},
		{"lmtp_generic_maps", m.reverse},
	}
}

// postsrsdMajor reads `dpkg-query -f '${db:Status-Abbrev} ${Version}'`
// output. Only an installed 1.x or 2.x package counts; 0 means SRS stays
// off.
func postsrsdMajor(status string) int {
	fields := strings.Fields(status)
	if len(fields) != 2 || (fields[0] != "ii" && fields[0] != "hi") {
		return 0
	}
	version := fields[1]
	if _, after, ok := strings.Cut(version, ":"); ok {
		version = after
	}
	majorText, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(majorText)
	if err != nil || major < 1 || major > 2 {
		return 0
	}
	return major
}

// postsrsdConfig renders the daemon config for its major version. The SRS
// domain is always set: left empty, 1.x falls back to $mydomain and 2.x to
// its first local domain.
func postsrsdConfig(major int, domain string) (path, body string) {
	if major == 1 {
		return srsFiles.v1Config, fmt.Sprintf(`# Managed by phpanel-agent. Re-applied on every agent start.
SRS_DOMAIN=%q
SRS_EXCLUDE_DOMAINS=""
SRS_SEPARATOR="="
SRS_SECRET=%q
SRS_HASHLENGTH="4"
SRS_HASHMIN="4"
SRS_FORWARD_PORT="%d"
SRS_REVERSE_PORT="%d"
RUN_AS="postsrsd"
SRS_LISTEN_ADDR="127.0.0.1"
CHROOT="/var/lib/postsrsd"
`, domain, srsFiles.keyFile, platform.SRSForwardPort, platform.SRSReversePort)
	}
	// 2.0 rewrites its own domain unless it is also listed as local.
	return srsFiles.v2Config, fmt.Sprintf(`# Managed by phpanel-agent. Re-applied on every agent start.
srs-domain = %q
domains = { %q }
socketmap = unix:`+postfixSpool+srsSocket+`
keep-alive = 30
original-envelope = embedded
secrets-file = %q
separator = "="
hash-length = 4
hash-minimum = 4
always-rewrite = off
unprivileged-user = "postsrsd"
chroot-dir = "/var/lib/postsrsd"
`, domain, domain, srsFiles.keyFile)
}

// Only stdout carries a lookup result. Postmap can warn on stderr and
// still succeed after a retry. Avoid echoing its diagnostics or signed
// addresses in bootstrap logs.
var srsCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output() // #nosec G204 -- constant executables and controlled lookup arguments
}

// ensureSRS configures postsrsd and points Postfix at it once a lookup
// through it works. Anything short of that removes the SRS settings, so a
// daemon that cannot run never defers inbound mail; forwarded mail then
// keeps its original sender, as before. Report Postfix edit failures.
func ensureSRS(ctx context.Context) error {
	maps, err := startPostsrsd(ctx)
	if err != nil {
		slog.Warn("host bootstrap: SRS disabled; forwarded mail keeps its original envelope sender and may fail SPF",
			"error", err)
		return withdrawSRS(ctx)
	}
	args := []string{"-e"}
	for _, kv := range srsPostfixSettings(maps) {
		args = append(args, kv[0]+"="+kv[1])
	}
	if _, err := srsCommand(ctx, "postconf", args...); err != nil {
		// After a version change the previous settings can still point
		// to a table that no longer exists.
		return errors.Join(fmt.Errorf("postconf -e SRS settings: %w", err), withdrawSRS(ctx))
	}
	return nil
}

func withdrawSRS(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	args := append([]string{"-X"}, srsPostfixKeys...)
	if _, err := srsCommand(ctx, "postconf", args...); err != nil {
		return fmt.Errorf("postconf -X SRS settings: %w", err)
	}
	return nil
}

func startPostsrsd(ctx context.Context) (srsMaps, error) {
	out, err := srsCommand(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Version}", "postsrsd")
	if err != nil {
		return srsMaps{}, fmt.Errorf("query postsrsd package: %w", err)
	}
	major := postsrsdMajor(string(out))
	if major == 0 {
		return srsMaps{}, fmt.Errorf("no supported postsrsd package installed (%s)", strings.TrimSpace(string(out)))
	}
	out, err = srsCommand(ctx, "postconf", "-h", "myhostname")
	if err != nil {
		return srsMaps{}, fmt.Errorf("postconf -h myhostname: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	domain := strings.ToLower(strings.TrimSpace(string(out)))
	if _, err := netip.ParseAddr(domain); err == nil || !sitefs.ValidDomain(domain) || !strings.Contains(domain, ".") {
		return srsMaps{}, fmt.Errorf("myhostname %q is not a fully qualified domain name", domain)
	}
	if err := mail.PrepareSRSExclusions(srsFiles.mailDir); err != nil {
		return srsMaps{}, err
	}
	if err := os.MkdirAll(filepath.Dir(srsFiles.dropIn), 0755); err != nil { // #nosec G301 -- systemd unit drop-in directory
		return srsMaps{}, fmt.Errorf("mkdir %s: %w", filepath.Dir(srsFiles.dropIn), err)
	}

	// Record work before publication. Matching bytes on a later pass do
	// not prove systemd loaded the drop-in or the daemon read its secret.
	pending := srsFiles.dropIn + ".pending"
	newMarker, err := writeIfChanged(pending, []byte("pending\n"), 0600)
	if err != nil {
		return srsMaps{}, fmt.Errorf("record postsrsd activation: %w", err)
	}
	secretChanged, err := ensurePostsrsdSecret()
	if err != nil {
		return srsMaps{}, err
	}
	path, body := postsrsdConfig(major, domain)
	configChanged, err := writeIfChanged(path, []byte(body), 0644)
	if err != nil {
		return srsMaps{}, fmt.Errorf("write %s: %w", path, err)
	}
	unit := postsrsdUnitDropIn
	if major == 2 {
		// postsrsd makes its socket world-writable. Restrict traversal
		// before every start, including when systemd restarts it on boot.
		unit += "ExecStartPre=/usr/bin/install -d -o root -g postfix -m 0750 " + postfixSpool + srsSocketDir + "\n"
	}
	unitChanged, err := writeIfChanged(srsFiles.dropIn, []byte(unit), 0644)
	if err != nil {
		return srsMaps{}, fmt.Errorf("write %s: %w", srsFiles.dropIn, err)
	}
	steps := [][]string{{"enable", "postsrsd"}, {"start", "postsrsd"}}
	if !newMarker || configChanged || unitChanged || secretChanged {
		steps = [][]string{{"daemon-reload"}, {"enable", "postsrsd"}, {"restart", "postsrsd"}}
	}
	for _, args := range steps {
		if _, err := srsCommand(ctx, "systemctl", args...); err != nil {
			return srsMaps{}, fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
		}
	}
	maps := srsMapsFor(major)
	if err := probePostsrsd(ctx, maps, domain); err != nil {
		return srsMaps{}, err
	}
	if err := os.Remove(pending); err != nil {
		return srsMaps{}, fmt.Errorf("clear postsrsd activation: %w", err)
	}
	if err := syncDir(filepath.Dir(pending)); err != nil {
		return srsMaps{}, fmt.Errorf("sync postsrsd activation: %w", err)
	}
	return maps, nil
}

// probePostsrsd checks both lookups before Postfix depends on them. Bound
// the whole wait separately from bootstrap so a stuck postmap leaves time
// to withdraw old settings. Never include a signed address in diagnostics.
func probePostsrsd(ctx context.Context, maps srsMaps, domain string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	reverse := maps.reverse
	if strings.HasPrefix(maps.probe, "socketmap:") {
		reverse = strings.TrimSuffix(maps.probe, "forward") + "reverse"
	}
	external := "example.org"
	if domain == external {
		external = "example.net"
	}
	sender := "probe@" + external
	for attempt := 0; attempt < srsProbeAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(srsProbeDelay):
			}
		}
		out, err := srsCommand(ctx, "postmap", "-q", sender, maps.probe)
		got := strings.TrimSpace(string(out))
		if err != nil || !strings.HasPrefix(got, "SRS0=") ||
			!strings.HasSuffix(got, "="+external+"=probe@"+domain) || strings.ContainsAny(got, "\r\n\x00") {
			continue
		}
		back, err := srsCommand(ctx, "postmap", "-q", got, reverse)
		if err == nil && strings.TrimSpace(string(back)) == sender {
			return nil
		}
	}
	return fmt.Errorf("postsrsd forward and reverse lookup failed for %s", domain)
}

// ensurePostsrsdSecret keeps an existing secret, since replacing it voids
// every SRS address already handed out, and creates one when the package
// left none. The secret signs bounce addresses: anyone who reads it can
// relay through the node, so it is kept 0600.
func ensurePostsrsdSecret() (bool, error) {
	file, err := os.OpenFile(srsFiles.keyFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, syscall.ELOOP):
		return false, fmt.Errorf("%s is a symlink; refusing to use it as the SRS secret", srsFiles.keyFile)
	case err == nil:
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return false, fmt.Errorf("stat SRS secret: %w", err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ok || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
			return false, errors.New("SRS secret must be a single-link regular file owned by the agent")
		}
		if info.Mode().Perm() != 0600 {
			if err := file.Chmod(0600); err != nil {
				return false, fmt.Errorf("chmod SRS secret: %w", err)
			}
		}
		// Allow a list of rotation keys, but never read an unbounded file.
		const maxSize = 64 << 10
		body, err := io.ReadAll(io.LimitReader(file, maxSize+1))
		if err != nil {
			return false, fmt.Errorf("read SRS secret: %w", err)
		}
		if len(body) > maxSize || bytes.IndexByte(body, 0) >= 0 {
			return false, errors.New("oversized or malformed SRS secret")
		}
		if len(bytes.TrimSpace(body)) != 0 {
			first, _, _ := bytes.Cut(body, []byte("\n"))
			if len(bytes.TrimSpace(first)) == 0 {
				return false, errors.New("empty primary SRS secret")
			}
			return false, nil
		}
	case !errors.Is(err, os.ErrNotExist):
		return false, fmt.Errorf("open SRS secret: %w", err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return false, fmt.Errorf("generate SRS secret: %w", err)
	}
	secret := base64.StdEncoding.EncodeToString(raw) + "\n"
	if err := atomicWrite(srsFiles.keyFile, []byte(secret), 0600); err != nil {
		return false, fmt.Errorf("write %s: %w", srsFiles.keyFile, err)
	}
	return true, nil
}
