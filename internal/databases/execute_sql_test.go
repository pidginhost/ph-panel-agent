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
		{"psql command", "postgresql", "psql", `\echo card-4111`, "\\echo card-4111\n", "--set=ON_ERROR_STOP=1"},
		{"copy in transaction", "postgresql", "psql", "BEGIN; COPY t TO STDOUT; COMMIT",
			`SELECT E'BEGIN; COPY t TO STDOUT; COMMIT' \gexec` + "\n", "--no-align"},
		{"postgres multiline", "postgresql", "psql", "SELECT 'card-4111\r\nline'; -- note\nSELECT 2",
			`SELECT E'SELECT ''card-4111\r\nline''; -- note\nSELECT 2' \gexec` + "\n", "--csv"},
		{"mariadb statements", "mariadb", "mariadb", "SELECT 1; -- note\nSELECT 'card-4111';", "SELECT 1; -- note\nSELECT 'card-4111';", "--skip-force"},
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

// The fixtures use a fixed marker in place of the per-query one.
func parsePsqlOutput(out string) (*agentv1.ExecuteSQLResponse, error) {
	return parsePsqlRows(out, "\x01N")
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
		{"literal marker", "\x01N\n\"\x01N\"\n", []string{"\x01N"}, [][]string{{"\x01N"}}},
		{"bare CR and quotes", "a\tb\n\"x\ry\"\t\"\"\"z\"\"\"\n", []string{"a", "b"}, [][]string{{"x\ry", `"z"`}}},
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

	resp, err = parseMySQLOutput("col\nvalue")
	assert.Error(t, err)
	assert.Nil(t, resp)
}

func TestPsqlRejectsIncompleteRecords(t *testing.T) {
	for _, out := range []string{"header", "a\nx", "a\n\"value\"", "a\nx\t", "a\n\"x\"junk\n", "a\n\x01N"} {
		resp, err := parsePsqlOutput(out)
		assert.Error(t, err)
		assert.Nil(t, resp)
	}
}

func TestPostgresResultFormats(t *testing.T) {
	for _, tc := range []struct {
		name, sql, script string
		want              [][]string
	}{
		{"literal and null", "SELECT col FROM t", `for arg in "$@"; do
case "$arg" in --pset=null=*) marker=${arg#--pset=null=} ;; esac
done
printf 'col\n\001N\n%s\n' "$marker"`, [][]string{{"\x01N"}, {"<null>"}}},
		{"copy text", "/* outer /* nested */ */ -- comment\nCOPY t TO STDOUT", `printf 'col\n"unpaired\n'`, [][]string{{"\"unpaired"}}},
		{"copy in transaction", "BEGIN; /* export */ COPY t TO STDOUT; COMMIT", `printf 'BEGIN\n"unpaired\nCOMMIT\n'`, [][]string{{"\"unpaired"}, {"COMMIT"}}},
		{"copy from before query", "COPY t FROM STDIN; SELECT col FROM t", `printf 'col\n"a\tb"\n'`, [][]string{{"a\tb"}}},
		{"client text", `\dt`, `printf 'col\n"unpaired\n'`, [][]string{{"\"unpaired"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, cred := databaseClientTestAccount(t)
			writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "psql"), "#!/bin/sh\ncat >/dev/null\n"+tc.script+"\n")
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			resp, err := executePostgres(t.Context(), cred, &agentv1.Database{Name: "app", Username: "alice"}, tc.sql)
			require.NoError(t, err)
			assert.Equal(t, tc.want, rowText(resp))
		})
	}
}

func TestPostgresDoesNotReturnPartialOutput(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := sqlCommandOutputLimitBytes
	sqlCommandOutputLimitBytes = 8
	t.Cleanup(func() { sqlCommandOutputLimitBytes = old })
	for script, want := range map[string]string{
		`printf 'col\nabc\ndef\n'`: "limit",
		// The database manager has no other text to show for a mistake.
		`printf 'col\nabc\n'; echo 'ERROR:  syntax error at or near "SELEC"' >&2; exit 3`: `syntax error at or near "SELEC"`,
	} {
		writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "psql"), "#!/bin/sh\ncat >/dev/null\n"+script+"\n")
		resp, err := executePostgres(t.Context(), cred, &agentv1.Database{Name: "app", Username: "alice"}, "SELECT 1; SELECT 2")
		require.ErrorContains(t, err, want)
		assert.Nil(t, resp)
	}
}

func TestPostgresPlainOutputPreservesLeadingEmptyValue(t *testing.T) {
	// COPY and meta-commands have no column metadata. The first line is
	// still the header in the panel's tabular representation.
	resp, err := parsePsqlRows("\nsecond\n\n", "")
	require.NoError(t, err)
	assert.Equal(t, []string{""}, resp.Columns)
	assert.Equal(t, [][]string{{"second"}, {""}}, rowText(resp))
}

func TestMariaDBClientCommandsWithCRLF(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb"), `#!/bin/sh
case "$*" in *--help*) exit 0 ;; esac
cat >/dev/null
case "$*" in *--binary-mode*) exit 1 ;; esac
printf 'col\nvalue\n'
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, sql := range []string{
		"SELECT 'value'\\G\r\n",
		"-- comment\r\nSELECT 1\\G\r\nSELECT 2\\G\r\n",
		"SELECT 'one'\\G\r\nSELECT 'two'\\G\r\n",
	} {
		resp, err := executeMySQL(t.Context(), cred, &agentv1.Database{Name: "app", Username: "alice"}, sql)
		require.NoError(t, err)
		assert.Equal(t, [][]string{{"value"}}, rowText(resp))
	}
}

func TestMariaDBQuotedLineEnds(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want bool
	}{
		{"SELECT 'it''s\r\ntext'", true},
		{"SELECT 'it\\'s\r\ntext'", true},
		{"SELECT \"first\r\nsecond\"", true},
		{"SELECT `a\r\nb` FROM t", true},
		{"SELECT 1 /* don't */\r\n-- don't\r\nSELECT 2", false},
		{"# don't\r\nSELECT 1\\G", false},
		{"SELECT 'a''b'\r\nFROM t", false},
		{"SELECT 1- -1\r\n", false},
	} {
		assert.Equal(t, tc.want, mariaDBQuotedCRLF(tc.sql), "%q", tc.sql)
	}
}

func TestPostgresCopyOutputSelection(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want bool
	}{
		{"BEGIN; -- export\r\nCOPY t TO STDOUT; COMMIT", true},
		{"SET LOCAL application_name = 'it''s;here'; COPY (SELECT 'x') TO /* nested /* comment */ */ STDOUT", true},
		{"COPY\"table\"(col)to stdout", true},
		{"COPY t FROM STDIN; SELECT 1", false},
		{"COPY t TO 'out'; SELECT 2", false},
		{"SELECT 1 /* ; COPY t TO STDOUT */", false},
		{"SELECT '; COPY t TO STDOUT'", false},
		{`SELECT E'it\'s; COPY t TO STDOUT'`, false},
		{`SELECT "col; COPY t TO STDOUT" FROM t`, false},
		{`SELECT $q$; COPY t TO STDOUT$q$`, false},
		{`SELECT $$; COPY t TO STDOUT$$`, false},
		{`SELECT column$tag$ FROM t; COPY (SELECT $$to stdout$$) TO STDOUT`, true},
	} {
		assert.Equal(t, tc.want, postgresCopy(tc.sql), tc.sql)
	}
}
