package mail

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMailboxStorageRejectsMalformedDovecotPasswdRows(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  string
		want string
	}{
		{name: "short row", row: "alice@example.com:{BLF-CRYPT}hash\n", want: "malformed"},
		{name: "zero uid", row: "alice@example.com:{BLF-CRYPT}hash:0:1001::/home/alice/Maildir/example.com/alice::\n", want: "invalid uid"},
		{name: "zero gid", row: "alice@example.com:{BLF-CRYPT}hash:1001:0::/home/alice/Maildir/example.com/alice::\n", want: "invalid gid"},
		{name: "relative home", row: "alice@example.com:{BLF-CRYPT}hash:1001:1001::home/alice::\n", want: "home must be absolute"},
		{name: "root home", row: "alice@example.com:{BLF-CRYPT}hash:1001:1001::/::\n", want: "filesystem root"},
		{name: "control in home", row: "alice@example.com:{BLF-CRYPT}hash:1001:1001::/home/alice\tbad::\n", want: "control character"},
		{name: "home outside mailbox layout", row: "alice@example.com:{BLF-CRYPT}hash:1001:1001::/home/alice/elsewhere::\n", want: "<tenant home>/Maildir/<domain>/<local>"},
		{name: "home of another mailbox", row: "alice@example.com:{BLF-CRYPT}hash:1001:1001::/home/alice/Maildir/example.com/bob::\n", want: "<tenant home>/Maildir/<domain>/<local>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dataDir, "passwd"), []byte(tc.row), 0o640))
			p := NewProvisioner(nil, dataDir)

			_, err := p.MailboxUsage(context.Background(), "alice@example.com")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
