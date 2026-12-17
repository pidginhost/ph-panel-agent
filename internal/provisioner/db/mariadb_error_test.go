package db_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

func TestMariaDBDiagnostics(t *testing.T) {
	const (
		separator = "--------------\n"
		code      = "ERROR 1054 (42S22)"
		message   = code + " at line 1: Unknown column 'missing_column' in 'SELECT'"
		echo      = separator + "SELECT 'echo'\nERROR 1000 (HY000): inside SQL\n" + separator + "\n"
		nul       = "ERROR at line 3: ASCII '\\0' appeared in the statement."
		fallback  = "client error"
	)
	for _, tc := range []struct {
		name, stderr, tenant, operator string
	}{
		{"plain", message + "\n", message, code},
		{"client warning", "mariadb: Warning: ignored setting\n" + message, message, code},
		{"server text", code + ": Couldn't execute 'task'", code + ": Couldn't execute 'task'", code},
		{"non UTF-8", message + "\xff", message + "\uFFFD", code},
		{"unframed prefix", "SELECT 'echo'\n" + message, message, code},
		{"CRLF", strings.ReplaceAll(echo+message+"\n", "\n", "\r\n"), message, code},
		{"multiple statements", echo + message + "\n" + echo + message, message, code},
		{"separator in SQL", separator + "SELECT 'a\n" + separator + "b'\n" + separator + "\n" + message, message, code},
		{"interrupted echo", separator + "SELECT 'echo'\nERROR 1000 (HY000): inside SQL", fallback, fallback},
		{"interrupted second echo", echo + message + "\n" + separator + "ERROR 1000 (HY000): inside SQL", fallback, fallback},
		{"empty", "", fallback, fallback},
		{"separator suffix", echo + message + "--------------\n", message + "--------------", code},
		{"binary import", nul + " Query: 'INSERT INTO t\nVALUES (1)'.", nul, fallback},
		{"dump query", "mariadb-dump: Couldn't execute 'SHOW CREATE TABLE t': Table 't' doesn't exist (1146)\n",
			"Table 't' doesn't exist (1146)", fallback},
		{"dump warning", "mariadb-dump: Warning: ignored setting\nmariadb-dump: Couldn't execute 'SHOW CREATE TABLE t': Access denied (1142)",
			"Access denied (1142)", fallback},
		{"async dump", "mariadb-dump: Couldn't execute async query 'SELECT * FROM t' (Access denied)",
			"Access denied", fallback},
		{"dump connection", "mariadb-dump: Got error: 1045: Access denied when trying to connect",
			"mariadb-dump: Got error: 1045: Access denied when trying to connect", fallback},
		{"interrupted dump", "mariadb-dump: Couldn't execute 'SHOW CREATE TABLE t", fallback, fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.tenant, db.MariaDBClientMessage(tc.stderr))
			assert.Equal(t, tc.operator, db.MariaDBErrorCode(tc.stderr))
		})
	}
}
