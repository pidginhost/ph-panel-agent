package knot

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
)

// Listener manages Knot's zone transfer listener for the DNS cluster: the
// node's operator-entered addresses at port 853 in server.listen-tls. The
// values the agent set are recorded in the ownership store; a value it did
// not set blocks enabling the listener and survives its removal. Knot binds
// listeners only at start, so a change needs a restart.
type Listener struct {
	p       *Provisioner
	restart func(ctx context.Context) error
	readPin func() ([]byte, error)
	procNet string // holds the kernel's tcp and tcp6 socket tables
	dial    func(ctx context.Context, target netip.AddrPort, pins [][]byte) error
}

// NewListener manages p's transfer listener. restart restarts knotd and
// returns once it is serving; readPin returns the pin of the node's
// persistent transfer key (host.ReadKnotTLSPin).
func NewListener(p *Provisioner, restart func(context.Context) error, readPin func() ([]byte, error)) *Listener {
	return &Listener{
		p: p, restart: restart, readPin: readPin, procNet: "/proc/net",
		dial: func(ctx context.Context, target netip.AddrPort, pins [][]byte) error {
			return dnscluster.VerifyPinnedTLS(ctx, netip.Addr{}, target, pins)
		},
	}
}

func listenValues(local []netip.Addr) []string {
	out := make([]string, 0, len(local))
	for _, a := range local {
		out = append(out, a.String()+"@"+transferPort)
	}
	slices.Sort(out)
	return out
}

// EnsureListener sets server.listen-tls to the local addresses in one
// configuration transaction and restarts knotd once for each committed
// value: when this call changed it, or when an earlier call committed it and
// did not finish the restart (the durable ListenRestart marker). Sockets
// that still do not match after that restart return ErrListenerMismatch and
// never cause another restart. The restart happens under the configuration
// lock.
func (l *Listener) EnsureListener(ctx context.Context, local []netip.Addr) (bool, error) {
	want := listenValues(local)
	changed := false
	err := l.p.withConfLock(ctx, func() error {
		if l.p.ownership == nil {
			return ErrNoOwnershipStore
		}
		owned, err := l.p.ownership.Owned()
		if err != nil {
			return fmt.Errorf("read dns cluster ownership: %w", err)
		}
		cur, err := l.p.confItem(ctx, "server.listen-tls")
		if err != nil {
			return err
		}
		curValues := strings.Fields(cur)
		var foreign []string
		for _, v := range curValues {
			if !slices.Contains(owned.Listen, v) {
				foreign = append(foreign, v)
			}
		}
		if len(foreign) > 0 && len(want) > 0 {
			// The agent never takes over or removes an operator's listener.
			return fmt.Errorf("%w: %s", dnscluster.ErrOperatorListener, strings.Join(foreign, " "))
		}
		// A withdrawal keeps operator values and removes only the agent's.
		target := slices.Concat(foreign, want)
		final := owned
		final.Listen, final.ListenRestart = want, false
		if !sameValues(curValues, target) {
			intent := owned
			intent.Listen = slices.Concat(owned.Listen, want)
			intent.ListenRestart = true
			if !sameOwned(intent, owned) {
				if err := l.p.ownership.SetOwned(intent); err != nil {
					return fmt.Errorf("record transfer listener intent: %w", err)
				}
			}
			owned = intent
			if _, err := l.p.confTxnLocked(ctx, func() error {
				if cur != "" {
					if err := l.p.runKnotcInTxn(ctx, "conf-unset", "server.listen-tls"); err != nil {
						return err
					}
				}
				if len(target) == 0 {
					return nil
				}
				return l.p.runKnotcInTxn(ctx, append([]string{"conf-set", "server.listen-tls"}, target...)...)
			}); err != nil {
				return fmt.Errorf("set transfer listener: %w", err)
			}
			changed = true
		}
		if !owned.ListenRestart {
			// knotd already restarted for this value; another restart would
			// bind the same sockets and only interrupt queries.
			if err := l.checkSockets(ctx, local); err != nil {
				return err
			}
			return l.recordListener(final, owned)
		}
		if err := l.restart(ctx); err != nil {
			return fmt.Errorf("restart knot for the transfer listener: %w", err)
		}
		changed = true
		// Keep old addresses recorded until the running sockets prove their
		// removal; a failed restart above keeps the marker for a retry.
		restarted := owned
		restarted.ListenRestart = false
		if err := l.recordListener(restarted, owned); err != nil {
			return err
		}
		if err := l.checkSockets(ctx, local); err != nil {
			return err
		}
		return l.recordListener(final, restarted)
	})
	if err != nil {
		return false, fmt.Errorf("ensure dns transfer listener: %w", err)
	}
	return changed, nil
}

func (l *Listener) recordListener(final, previous dnscluster.OwnedObjects) error {
	if !sameOwned(final, previous) {
		if err := l.p.ownership.SetOwned(final); err != nil {
			return fmt.Errorf("record transfer listener: %w", err)
		}
	}
	return nil
}

// VerifyListener checks that knotd listens on exactly the local addresses
// at port 853 among its own addresses, and with local addresses, that
// knotc's cert-key and a pinned TLS handshake to each address match the
// node's transfer key.
func (l *Listener) VerifyListener(ctx context.Context, local []netip.Addr) error {
	if err := l.checkSockets(ctx, local); err != nil {
		return err
	}
	if len(local) == 0 {
		return nil
	}
	pin, err := l.readPin()
	if err != nil {
		return fmt.Errorf("read transfer key pin: %w", err)
	}
	res, err := l.p.exec.Run(ctx, "knotc", "status", "cert-key")
	if err != nil {
		return fmt.Errorf("knotc status cert-key: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("knotc status cert-key failed (exit %d): %s", res.ExitCode, knotctl.Output(res))
	}
	if got, want := strings.TrimSpace(res.Stdout), base64.StdEncoding.EncodeToString(pin); got != want {
		return fmt.Errorf("knotd cert-key %q is not the transfer key %s", got, want)
	}
	for _, a := range local {
		if err := l.dial(ctx, netip.AddrPortFrom(a, dnscluster.TransferPort), [][]byte{pin}); err != nil {
			return fmt.Errorf("transfer listener %s: %w", netip.AddrPortFrom(a, dnscluster.TransferPort), err)
		}
	}
	return nil
}

var errSocketTable = errors.New("kernel socket table unreadable")

// checkSockets compares the TCP 853 listeners on this knotd's addresses
// (server.listen plus local) with local plus any operator listen-tls value
// at 853. A wildcard 853 listener nobody configured is wrong. Other
// daemons on other addresses are not Knot's.
func (l *Listener) checkSockets(ctx context.Context, local []netip.Addr) error {
	listening, err := tcpListeners(l.procNet, dnscluster.TransferPort)
	if err != nil {
		return fmt.Errorf("%w: %w", errSocketTable, err)
	}
	listen, err := l.p.confItem(ctx, "server.listen")
	if err != nil {
		return err
	}
	tls, err := l.p.confItem(ctx, "server.listen-tls")
	if err != nil {
		return err
	}
	ours := map[netip.Addr]bool{}
	expected := map[netip.Addr]bool{}
	owned, err := l.p.ownership.Owned()
	if err != nil {
		return fmt.Errorf("read dns cluster listener ownership: %w", err)
	}
	for _, v := range owned.Listen {
		if a, _, ok := parseListenValue(v); ok {
			ours[a] = true
		}
	}
	for _, a := range local {
		ours[a], expected[a] = true, true
	}
	for _, v := range strings.Fields(listen) {
		if a, _, ok := parseListenValue(v); ok {
			ours[a] = true
		}
	}
	for _, v := range strings.Fields(tls) {
		if a, port, ok := parseListenValue(v); ok && port == transferPort {
			expected[a] = true
		}
	}
	var problems []string
	for _, a := range local {
		if !listening[a] {
			problems = append(problems, "not listening on "+netip.AddrPortFrom(a, dnscluster.TransferPort).String())
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(listening), netip.Addr.Compare) {
		if (a.IsUnspecified() || ours[a]) && !expected[a] {
			problems = append(problems, "unexpected listener on "+netip.AddrPortFrom(a, dnscluster.TransferPort).String())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", dnscluster.ErrListenerMismatch, strings.Join(problems, "; "))
	}
	return nil
}

// parseListenValue splits a Knot listen value, address@port.
func parseListenValue(v string) (netip.Addr, string, bool) {
	host, port, _ := strings.Cut(v, "@")
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, "", false
	}
	return a.Unmap(), port, true
}

// tcpListeners returns the addresses with a TCP socket listening on port,
// from the kernel tables tcp and tcp6 in dir. A missing tcp6 table means
// IPv6 is off.
func tcpListeners(dir string, port uint16) (map[netip.Addr]bool, error) {
	out := map[netip.Addr]bool{}
	for _, name := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- the kernel's /proc/net table
		if err != nil {
			if name == "tcp6" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Scan() // header
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 4 || f[3] != "0A" { // TCP_LISTEN
				continue
			}
			addr, p, err := parseProcAddr(f[1])
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", name, err)
			}
			if p == port {
				out[addr] = true
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseProcAddr decodes "0100007F:0035": the address in 32-bit words of
// host byte order (little-endian on supported platforms), the port in hex.
func parseProcAddr(s string) (netip.Addr, uint16, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, errors.New("malformed socket address")
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, errors.New("malformed socket address")
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, errors.New("malformed socket port")
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr.Unmap(), uint16(port), nil
}
