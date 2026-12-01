package mail

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDKIMTablesPreserveStateWhenMailMapsAreUnknown(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mapName    string
		body       string
		missing    bool
		unreadable bool
	}{
		{name: "missing mailboxes", mapName: "mailboxes", missing: true},
		{name: "missing aliases", mapName: "aliases", missing: true},
		{name: "unreadable aliases", mapName: "aliases", unreadable: true},
		{name: "malformed mailbox", mapName: "mailboxes", body: "broken\tmailbox/\n"},
		{name: "malformed alias", mapName: "aliases", body: "broken\trecipient@example.com\n"},
		{name: "missing value", mapName: "aliases", body: "info@example.com\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			dkimRoot := filepath.Join(dataDir, "dkim")
			require.NoError(t, os.MkdirAll(filepath.Join(dkimRoot, "example.com"), 0700))
			require.NoError(t, os.WriteFile(filepath.Join(dkimRoot, "example.com", "phpanel.private"), []byte("test key"), 0600))
			require.NoError(t, os.WriteFile(filepath.Join(dkimRoot, "signing_keys"), []byte("previous table\n"), 0644))
			for _, name := range []string{"mailboxes", "aliases"} {
				path := filepath.Join(dataDir, name)
				if name == tc.mapName {
					if tc.missing {
						continue
					}
					if tc.unreadable {
						require.NoError(t, os.Mkdir(path, 0700))
						continue
					}
					require.NoError(t, os.WriteFile(path, []byte(tc.body), 0644))
				} else {
					require.NoError(t, os.WriteFile(path, nil, 0644))
				}
			}
			p := NewProvisioner(nil, dataDir)
			changed, err := p.rebuildDKIMTables()
			require.Error(t, err)
			assert.False(t, changed)
			body, err := os.ReadFile(filepath.Join(dkimRoot, "signing_keys"))
			require.NoError(t, err)
			assert.Equal(t, "previous table\n", string(body))
		})
	}
}

func TestDKIMDomainsParsePostfixMapSources(t *testing.T) {
	dataDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "mailboxes"), []byte(
		"# Retained fragment comment: ignored@example.com\nuser@MAIL.example.com tenant/Maildir/\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "aliases"), []byte(
		"@catchall.example.com recipient@destination.example.com\ninfo@alias.example.com\trecipient@destination.example.com\n"), 0644))
	domains, err := NewProvisioner(nil, dataDir).aggregateMailDomains()
	require.NoError(t, err)
	assert.Equal(t, map[string]struct{}{
		"mail.example.com": {}, "catchall.example.com": {}, "alias.example.com": {},
	}, domains)
}
