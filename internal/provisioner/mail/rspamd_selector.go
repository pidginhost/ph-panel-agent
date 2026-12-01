package mail

import (
	"fmt"
	"strings"
	"unicode"
)

// rspamdUserSelector renders the ratelimit selector matching any of users,
// escaped for the UCL double-quoted string it is written into. There are
// two quoting layers: each user is a single-quoted selector argument, and
// the whole selector is a UCL string in which '"' and '\' must be escaped.
func rspamdUserSelector(users []string) (string, error) {
	args := make([]string, 0, len(users))
	for _, user := range users {
		arg, err := rspamdSelectorArg(user)
		if err != nil {
			return "", err
		}
		args = append(args, arg)
	}
	return rspamdQuoteString("user.lower.in(" + strings.Join(args, ",") + ")"), nil
}

// rspamdSelectorArg renders value as a single-quoted rspamd selector
// argument. The selector grammar does not unescape: a backslash sequence
// reaches the matcher verbatim, so a value holding a single quote, a
// backslash, or a line break has no correct rendering and is refused. "$"
// is refused too, because the selector sits in a UCL string where "$"
// starts a variable reference.
func rspamdSelectorArg(value string) (string, error) {
	for _, r := range value {
		if r == '\'' || r == '\\' || r == '$' || unicode.IsControl(r) {
			return "", fmt.Errorf("value %q cannot be written as an rspamd selector argument", value)
		}
	}
	return "'" + value + "'", nil
}
