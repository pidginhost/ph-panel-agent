package databases

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// Every local user can read a command line, so the statement, which holds
// the tenant's data, must go to the client on standard input.
func TestExecuteSQLKeepsStatementOffTheCommandLine(t *testing.T) {
	const value = "card-4111"
	for _, tc := range []struct {
		name, engine, client, sql, stdin, option string
	}{
		{"mariadb", "mariadb", "mariadb", "SELECT 'card-4111'", "SELECT 'card-4111'", "--batch"},
		{"mariadb keeps line ends", "mariadb", "mariadb", "SELECT 'card-4111\r\nx'", "SELECT 'card-4111\r\nx'", "--binary-mode"},
		{"postgres", "postgresql", "psql", `SELECT 'card-4111', E'a\nb'; SELECT :x`,
			`SELECT E'SELECT ''card-4111'', E''a\\nb''; SELECT :x' \gexec` + "\n", "--set=ON_ERROR_STOP=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, cred := databaseClientTestAccount(t)
			writeDatabaseTimeoutExecutable(t, filepath.Join(bin, tc.client), `#!/bin/sh
case "$*" in *--help*) exit 0 ;; esac
printf 'args\n%s\n' "$*"
printf 'stdin '
od -An -tx1 | tr -d ' \n'
echo
`)
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			resp, err := executeSQLForDatabase(t.Context(), cred, &agentv1.Database{Name: "app", Username: "alice", Password: "pw", Engine: tc.engine}, tc.sql)
			require.NoError(t, err)
			require.Len(t, resp.Rows, 2)
			args, stdin := strings.Join(rowText(resp)[0], "\t"), rowText(resp)[1][0]
			assert.NotContains(t, args, value)
			assert.Contains(t, args, tc.option)
			assert.Equal(t, fmt.Sprintf("stdin %x", tc.stdin), stdin)
		})
	}
	for _, engine := range []string{"mariadb", "postgresql"} {
		_, err := executeSQLForDatabase(t.Context(), nil, &agentv1.Database{Name: "app", Engine: engine}, "SELECT 1\x00")
		assert.ErrorContains(t, err, "NUL byte")
	}
}

func rowText(resp *agentv1.ExecuteSQLResponse) [][]string {
	var out [][]string
	for _, row := range resp.Rows {
		var values []string
		for _, v := range row.Values {
			if v.IsNull {
				values = append(values, "<null>"+v.Value)
			} else {
				values = append(values, v.Value)
			}
		}
		out = append(out, values)
	}
	return out
}

func TestParsePsqlOutputKeepsValues(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		columns   []string
		rows      [][]string
	}{
		{"null and empty", "a\tb\n\x01N\t\n", []string{"a", "b"}, [][]string{{"<null>", ""}}},
		{"quotes, tab and line ends", "a\tb\tc\n\"say \"\"hi\"\"\"\t\"x\ty\"\t\"1\r\n2\n\n3\"\n", []string{"a", "b", "c"}, [][]string{{`say "hi"`, "x\ty", "1\r\n2\n\n3"}}},
		{"single empty column", "a\n\n\nx\n\n", []string{"a"}, [][]string{{""}, {""}, {"x"}, {""}}},
		{"only a quoted value", "a\n\"\"\"\"\n", []string{"a"}, [][]string{{`"`}}},
		{"command tag", "UPDATE 3\n", []string{"UPDATE 3"}, nil},
		{"tag before a result", "INSERT 0 1\na\n1\n", []string{"INSERT 0 1"}, [][]string{{"a"}, {"1"}}},
		{"copy to stdout", "1\ta\"b\t\\N\n", []string{"1", `a"b`, `\N`}, nil},
		{"no output", "", nil, nil},
		{"rows without columns", "\n\n", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := parsePsqlOutput(tc.out)
			require.NoError(t, err)
			assert.Equal(t, tc.columns, resp.Columns)
			assert.Equal(t, tc.rows, rowText(resp))
		})
	}
	_, err := parsePsqlOutput("a\n\"open")
	assert.Error(t, err)
}

func TestParseMySQLOutputKeepsEmptyRows(t *testing.T) {
	resp, err := parseMySQLOutput("a\n\nx\\ty\nNULL\nz\r\n\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, resp.Columns)
	// Escapes stay as the client prints them: the panel undoes them.
	assert.Equal(t, [][]string{{""}, {`x\ty`}, {"<null>"}, {"z\r"}, {""}}, rowText(resp))

	resp, err = parseMySQLOutput("")
	require.NoError(t, err)
	assert.Empty(t, resp.Columns)
	assert.Empty(t, resp.Rows)
}
