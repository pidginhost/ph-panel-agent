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

func QuoteValueMySQL(val string) string {
	val = strings.ReplaceAll(val, `\`, `\\`)
	val = strings.ReplaceAll(val, `'`, `\'`)
	return "'" + val + "'"
}

func QuoteIdentPG(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func QuoteValuePG(val string) string {
	if !strings.Contains(val, "$$") {
		return "$$" + val + "$$"
	}
	for i := 0; ; i++ {
		tag := fmt.Sprintf("$q%d$", i)
		if !strings.Contains(val, tag) {
			return tag + val + tag
		}
	}
}
