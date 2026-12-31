package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/dnstemplate"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// knotUnitDropIn holds Knot to a quarter of a static node's memory and one of
// its two CPUs. An operator's drop-in that sorts after it takes precedence.
const knotUnitDropIn = "[Service]\nMemoryMax=1G\nCPUQuota=100%\n"

// ensureKnotLimits keeps a flood on a static node's DNS from starving its
// sites: response rate limiting in Knot and systemd limits on its unit. The
// two are independent, so a failure of one does not skip the other. confdb
// goes first, so the restart that loads the unit limits comes after it.
func ensureKnotLimits(ctx context.Context, unitDir string, run knotCommandRunner, systemctl func(context.Context, ...string) error) error {
	var errs []error
	if err := ensureKnotRateLimit(ctx, run); err != nil {
		errs = append(errs, fmt.Errorf("knot rate limit: %w", err))
	}
	if err := ensureKnotUnitLimits(ctx, unitDir, systemctl); err != nil {
		errs = append(errs, fmt.Errorf("knot unit limits: %w", err))
	}
	return errors.Join(errs...)
}

// ensureKnotRateLimit sets, in one transaction, each rate limit item confdb
// lacks. Values already present are operator or earlier choices and stay.
//
// Knot 3.4 also limits TCP and TLS, by the CPU time a client takes, which
// drops zone transfers and refreshes between publishers; the time limit is
// turned off. Knot 3.3 limits UDP alone and refuses to even read that item.
func ensureKnotRateLimit(ctx context.Context, run knotCommandRunner) error {
	var sets [][]string
	created := map[string]bool{}
	for _, s := range []struct {
		section, item, value string
		optional             bool // not every release knows the item
	}{
		{section: "mod-rrl[static]", item: "rate-limit", value: "200"},
		{section: "mod-rrl[static]", item: "time-rate-limit", value: "0", optional: true},
		{section: "template[default]", item: "global-module", value: dnstemplate.RateLimitModule},
	} {
		item := s.section + "." + s.item
		out, err := run(ctx, "conf-read", item)
		switch {
		case err == nil && strings.TrimSpace(string(out)) != "":
			continue
		case err != nil && s.optional && strings.Contains(string(out), "(invalid item)"):
			continue
		case err != nil && strings.Contains(string(out), "(invalid identifier)"):
			// The section is missing, and conf-set refuses one that exists.
			if !created[s.section] {
				sets = append(sets, []string{"conf-set", s.section})
				created[s.section] = true
			}
		case err != nil && !knotConfigItemNotFound(out):
			return knotCommandError("read "+item, out, err)
		}
		sets = append(sets, []string{"conf-set", item, s.value})
	}
	if len(sets) == 0 {
		return nil
	}
	return knotConfTransaction(ctx, run, "rate limit", sets)
}

// ensureKnotUnitLimits writes the knot unit's drop-in and restarts a running
// Knot when it changed: daemon-reload alone does not apply the limits to it
// on every systemd release (257 does not). A marker keeps a failed reload or
// restart pending for the next start.
func ensureKnotUnitLimits(ctx context.Context, unitDir string, systemctl func(context.Context, ...string) error) error {
	dir := filepath.Join(unitDir, "knot.service.d")
	path := filepath.Join(dir, "50-phpanel-static.conf")
	restart := knotRestart(filepath.Join(dir, ".restart-pending"))
	current, err := os.ReadFile(path) // #nosec G304 -- agent-managed drop-in
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if string(current) != knotUnitDropIn {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- systemd drop-in dir
			return fmt.Errorf("create %s: %w", dir, err)
		}
		if err := restart.mark(); err != nil {
			return err
		}
	}
	pending, err := restart.needed()
	if err != nil || !pending {
		return err
	}
	// An unchanged retry must finish any directory sync that failed after rename.
	if _, err := provisioner.ReplaceSystemFile(path, []byte(knotUnitDropIn), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"try-restart", "knot"}} {
		if err := systemctl(ctx, args...); err != nil {
			return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
		}
	}
	return restart.complete()
}
