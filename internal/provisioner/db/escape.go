package db

import (
	"fmt"
	"regexp"
	"strings"
)

var validNameRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)

func ValidateName(name string) error {
	if !validNameRe.MatchString(name) {
		return fmt.Errorf("invalid SQL identifier %q: must match [a-zA-Z_][a-zA-Z0-9_]{0,63}", name)
	}
	return nil
}

func QuoteIdentMySQL(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

// grantPatternEscaper escapes what a database-level grant reads as LIKE
// syntax in a database name: the wildcards and the escape character.
var grantPatternEscaper = strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`)

// QuoteGrantDatabaseMySQL quotes a database name for the ON clause of a
// database-level GRANT. There `_` and `%` are wildcards even inside
// backticks, so a grant on `john__wp` would also cover `john2_wp`. Every
// other statement reads the name literally and takes QuoteIdentMySQL.
func QuoteGrantDatabaseMySQL(name string) string {
	return QuoteIdentMySQL(grantPatternEscaper.Replace(name))
}

func QuoteValueMySQL(val string) string {
	val = strings.ReplaceAll(val, `\`, `\\`)
	val = strings.ReplaceAll(val, `'`, `\'`)
	return "'" + val + "'"
}

func QuoteIdentPG(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// QuoteValuePG dollar-quotes val. A value that ends in $ joins the closing
// delimiter's first character, so the delimiter must not occur in val+"$".
func QuoteValuePG(val string) string {
	if !strings.Contains(val+"$", "$$") {
		return "$$" + val + "$$"
	}
	for i := 0; ; i++ {
		tag := fmt.Sprintf("$q%d$", i)
		if !strings.Contains(val+"$", tag) {
			return tag + val + tag
		}
	}
}
