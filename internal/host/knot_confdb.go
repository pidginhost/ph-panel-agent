package host

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/dnstemplate"
)

type knotCommandRunner func(context.Context, ...string) ([]byte, error)

// ensureKnotListenConfdb repairs a missing authoritative DNS listener in the
// live configuration database. The text configuration is only imported when
// confdb is first created, so patching knot.conf alone cannot converge a host
// that already imported a release-specific commented listen directive.
// Existing values are preserved to respect operator-managed bindings.
func ensureKnotListenConfdb(ctx context.Context, binds []string, run knotCommandRunner) (bool, error) {
	if len(binds) == 0 {
		return false, errors.New("no listen addresses for Knot confdb")
	}

	out, err := run(ctx, "conf-read", "server.listen")
	if err == nil && strings.TrimSpace(string(out)) != "" {
		return false, nil
	}
	if err != nil && !knotConfigItemNotFound(out) {
		return false, knotCommandError("read server.listen", out, err)
	}

	setArgs := append([]string{"conf-set", "server.listen"}, binds...)
	if err := knotConfTransaction(ctx, run, "server.listen", [][]string{setArgs}); err != nil {
		return false, err
	}
	return true, nil
}

// ensureKnotDefaultTemplate sets each dnstemplate.Common item that
// template[default] lacks, in one transaction. Values already present are
// operator or earlier bootstrap choices and stay. The agent's cluster
// templates copy these items, since Knot templates do not inherit.
func ensureKnotDefaultTemplate(ctx context.Context, run knotCommandRunner) error {
	var items []knotConfItem
	for _, s := range dnstemplate.Common {
		items = append(items, knotConfItem{section: "template[default]", item: s.Item, value: s.Value})
	}
	_, err := ensureKnotConfItems(ctx, run, "default template", items)
	return err
}

// knotConfItem is a confdb value bootstrap sets when it is missing.
type knotConfItem struct {
	section, item, value string
	optional             bool // not every Knot release has the item
}

// ensureKnotConfItems sets each item confdb lacks, creating its section where
// needed, in one transaction. It returns what conf-read printed for the items
// it kept, by "section.item".
func ensureKnotConfItems(ctx context.Context, run knotCommandRunner, what string, items []knotConfItem) (map[string]string, error) {
	var sets [][]string
	kept := map[string]string{}
	created := map[string]bool{}
	for _, i := range items {
		name := i.section + "." + i.item
		out, err := run(ctx, "conf-read", name)
		switch {
		case err == nil && strings.TrimSpace(string(out)) != "":
			kept[name] = strings.TrimSpace(string(out))
			continue
		case err != nil && i.optional && strings.Contains(string(out), "(invalid item)"):
			continue
		case err != nil && strings.Contains(string(out), "(invalid identifier)"):
			// The section is missing, and conf-set refuses one that exists.
			if !created[i.section] {
				sets = append(sets, []string{"conf-set", i.section})
				created[i.section] = true
			}
		case err != nil && !knotConfigItemNotFound(out):
			return nil, knotCommandError("read "+name, out, err)
		}
		sets = append(sets, []string{"conf-set", name, i.value})
	}
	if len(sets) == 0 {
		return kept, nil
	}
	return kept, knotConfTransaction(ctx, run, what, sets)
}

func knotConfigItemNotFound(out []byte) bool {
	message := strings.ToLower(string(out))
	return strings.Contains(message, "item not found") || strings.Contains(message, "no such item")
}

func knotCommandError(action string, out []byte, err error) error {
	detail := strings.TrimSpace(string(out))
	if detail == "" {
		return fmt.Errorf("%s: %w", action, err)
	}
	return fmt.Errorf("%s: %w (%s)", action, err, detail)
}

// runKnotc runs knotc against the system control socket.
func runKnotc(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "knotc", args...).CombinedOutput() // #nosec G204 -- fixed binary; callers pass agent-built arguments
}
