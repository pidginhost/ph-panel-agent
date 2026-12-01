package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stubNft(t *testing.T, fail, listing string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	calls, rules := filepath.Join(dir, "calls"), filepath.Join(dir, "rules")
	t.Setenv("PATH", dir)
	t.Setenv("PHPANEL_NFT_CALLS", calls)
	t.Setenv("PHPANEL_NFT_RULES", rules)
	t.Setenv("PHPANEL_NFT_FAIL", fail)
	t.Setenv("PHPANEL_NFT_LISTING", listing)
	t.Setenv("PHPANEL_NFT_TABLES", nftActiveTenantTable)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "nft"), []byte(`#!/bin/sh
printf '%s\n' "$*" >> "$PHPANEL_NFT_CALLS"
if [ "$*" = "$PHPANEL_NFT_FAIL" ]; then
    printf '%s\n' 'injected nft failure' >&2
    exit 1
fi
case "$*" in
    '-f -') /bin/cat >> "$PHPANEL_NFT_RULES" ;;
    'list chain inet phpanel input') printf '%s\n' "$PHPANEL_NFT_LISTING" ;;
    '-j list tables inet') printf '%s\n' "$PHPANEL_NFT_TABLES" ;;
esac
`), 0o700))
	return calls, rules
}

func TestEnsureNftablesPhpanelChain(t *testing.T) {
	for _, tc := range []struct {
		name, fail, listing string
		tables              string
		wantCalls           int
		wantError           bool
	}{
		{name: "converges", listing: nftInputChainWithListenerRule, wantCalls: 12},
		{name: "table failure", fail: "add table inet phpanel", wantCalls: 1, wantError: true},
		{name: "input failure", fail: "add chain inet phpanel input { type filter hook input priority 0 ; policy accept ; }", wantCalls: 2, wantError: true},
		{name: "output failure", fail: "add chain inet phpanel output { type filter hook output priority 0 ; policy accept ; }", wantCalls: 3, wantError: true},
		{name: "load failure", fail: "-f -", wantCalls: 4, wantError: true},
		{name: "inspection failure", fail: "list chain inet phpanel input", wantCalls: 5, wantError: true},
		{name: "ineffective chain", listing: strings.Replace(nftInputChainWithListenerRule, "hook input", "hook output", 1), wantCalls: 5, wantError: true},
		{name: "table inspection failure", listing: nftInputChainWithListenerRule, fail: "-j list tables inet", wantCalls: 6, wantError: true},
		{name: "dormant table", listing: nftInputChainWithListenerRule, tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":["dormant"]}}]}`, wantCalls: 6, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, rules := stubNft(t, tc.fail, tc.listing)
			if tc.tables != "" {
				t.Setenv("PHPANEL_NFT_TABLES", tc.tables)
			}
			err := ensureNftablesPhpanelChain(context.Background())
			if tc.wantError {
				require.ErrorIs(t, err, ErrTenantListenerProtection)
			} else {
				require.NoError(t, err)
				require.NoError(t, ensureNftablesPhpanelChain(context.Background()))
				body, err := os.ReadFile(rules)
				require.NoError(t, err)
				want := "flush chain inet phpanel input\n" +
					"add rule inet phpanel input socket cgroupv2 level 1 \"phpanel\" ct state new counter drop comment \"phpanel-tenant-listeners\"\n"
				assert.Equal(t, want+want, string(body))
			}
			body, err := os.ReadFile(calls)
			require.NoError(t, err)
			history := strings.Split(strings.TrimSpace(string(body)), "\n")
			require.Len(t, history, tc.wantCalls)
			for _, call := range history {
				assert.NotContains(t, call, "flush")
				assert.NotContains(t, call, "delete")
				if strings.Contains(call, "output") {
					assert.Equal(t, "add chain inet phpanel output { type filter hook output priority 0 ; policy accept ; }", call)
				}
			}
		})
	}
}

func TestEnsureNftablesPhpanelChainUnavailable(t *testing.T) {
	for _, tc := range []string{"missing nft", "cancelled"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc == "missing nft" {
				t.Setenv("PATH", t.TempDir())
			} else {
				stubNft(t, "", nftInputChainWithListenerRule)
				cancel()
			}
			err := ensureNftablesPhpanelChain(ctx)
			require.ErrorIs(t, err, ErrTenantListenerProtection)
			if tc == "cancelled" {
				assert.ErrorIs(t, err, context.Canceled)
			}
		})
	}
}
