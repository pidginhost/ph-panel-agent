// Package knotctl coordinates the agent's knotc transactions. Knot opens a
// configuration transaction only while no zone transaction is open, and one
// transaction per zone; a conflicting begin fails with "too many
// transactions" (knotc(8)).
package knotctl

import (
	"context"
	"strings"
	"sync"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// Transactions is the process-wide gate. The DNS provisioner and the ACME
// DNS-01 solver both open transactions on the same daemon.
var Transactions = &Gate{}

// Gate admits one configuration transaction, or any number of zone
// transactions on distinct zones. A waiting configuration change holds
// back new zone transactions so it is not starved. Waits are cancellable.
type Gate struct {
	mu          sync.Mutex
	conf        bool
	confWaiting int
	zones       map[string]bool
	changed     chan struct{}
}

// Conf waits for the configuration transaction slot.
func (g *Gate) Conf(ctx context.Context) (func(), error) {
	g.mu.Lock()
	g.confWaiting++
	g.mu.Unlock()
	return g.acquire(ctx, func() bool {
		if g.conf || len(g.zones) > 0 {
			return false
		}
		g.confWaiting--
		g.conf = true
		return true
	}, func() {
		g.confWaiting--
	}, func() {
		g.conf = false
	})
}

// Zone waits for the transaction slot of zone.
func (g *Gate) Zone(ctx context.Context, zone string) (func(), error) {
	zone = strings.ToLower(strings.TrimSuffix(zone, ".")) + "."
	return g.acquire(ctx, func() bool {
		if g.conf || g.confWaiting > 0 || g.zones[zone] {
			return false
		}
		if g.zones == nil {
			g.zones = make(map[string]bool)
		}
		g.zones[zone] = true
		return true
	}, func() {}, func() {
		delete(g.zones, zone)
	})
}

// acquire retries take under the lock until it succeeds or ctx ends; abandon
// runs under the lock when the wait is canceled. The returned release runs
// free under the lock once.
func (g *Gate) acquire(ctx context.Context, take func() bool, abandon, free func()) (func(), error) {
	for {
		g.mu.Lock()
		if err := ctx.Err(); err != nil {
			abandon()
			g.broadcast()
			g.mu.Unlock()
			return nil, err
		}
		if take() {
			g.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					g.mu.Lock()
					free()
					g.broadcast()
					g.mu.Unlock()
				})
			}, nil
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			g.mu.Lock()
			abandon()
			g.broadcast()
			g.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

// broadcast wakes every waiter; the caller holds mu.
func (g *Gate) broadcast() {
	if g.changed != nil {
		close(g.changed)
		g.changed = nil
	}
}

// Output is knotc's diagnostic for a failed command. knotc prints its
// errors on stdout, so stderr alone is often empty.
func Output(res platform.CmdResult) string {
	return strings.TrimSpace(strings.TrimSpace(res.Stdout) + " " + strings.TrimSpace(res.Stderr))
}
