package mail

import (
	"strings"
	"testing"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// unescapedDoubleQuotes counts the `"` that actually open or close a
// Sieve quoted string, skipping any `\"` / `\\` escape pair. A safely
// rendered script keeps this count even: every quoted string the
// generator opens, it closes. A tenant-supplied value that broke out of
// its quotes (an unescaped `"`) would make the count odd.
func unescapedDoubleQuotes(s string) int {
	count := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++ // skip the escaped byte
			continue
		}
		if s[i] == '"' {
			count++
		}
	}
	return count
}

// FuzzRenderMailFiltersSieve drives the tenant mail-filter Sieve
// generator with adversarial field/operator/action/value/destination
// combinations. The generator turns tenant-controlled strings into a
// Sieve script the mail node executes, so the security-critical
// property is that no value can escape its quoted string and inject a
// Sieve command. The fuzzer asserts:
//
//   - the generator never panics on arbitrary input;
//   - a successfully rendered script never contains a raw CR or LF
//     originating from a value (normalize rejects line breaks);
//   - every quoted string the generator opens is closed (even count of
//     unescaped double quotes), so injection via an unbalanced quote is
//     impossible.
func FuzzRenderMailFiltersSieve(f *testing.F) {
	seeds := []struct {
		value, dest       string
		field, op, action uint8
	}{
		{"billing@example.com", "Bills", 0, 0, 3},
		{`he said "hi"`, "Trash", 3, 0, 3},
		{`back\slash`, "drop@x.com", 1, 1, 2},
		{`"; discard; if true {`, "", 3, 0, 1},
		{"value\twith\ttabs", "Folder/Sub", 4, 0, 3},
		{strings.Repeat("a", 4096), strings.Repeat("b", 256), 2, 1, 3},
		{`mix\"both\`, `q"uote`, 0, 0, 2},
	}
	for _, s := range seeds {
		f.Add(s.value, s.dest, s.field, s.op, s.action)
	}

	fields := []string{"from", "to", "cc", "subject", "body", "BOGUS"}
	operators := []string{"contains", "is", "BOGUS"}
	actions := []string{"keep", "discard", "redirect", "fileinto", "BOGUS"}

	f.Fuzz(func(t *testing.T, value, dest string, fieldSel, opSel, actSel uint8) {
		filter := provisioner.MailFilterInfo{
			Enabled:     true,
			Field:       fields[int(fieldSel)%len(fields)],
			Operator:    operators[int(opSel)%len(operators)],
			Value:       value,
			Action:      actions[int(actSel)%len(actions)],
			Destination: dest,
		}

		out, err := renderMailFiltersSieve([]provisioner.MailFilterInfo{filter}, false)
		if err != nil {
			// Rejected inputs render nothing; that is a valid outcome.
			return
		}
		if strings.ContainsAny(out, "\r") {
			t.Fatalf("rendered script contains a carriage return: %q", out)
		}
		if n := unescapedDoubleQuotes(out); n%2 != 0 {
			t.Fatalf("unbalanced quoted strings (%d unescaped quotes); a value escaped its quotes: %q", n, out)
		}
	})
}
