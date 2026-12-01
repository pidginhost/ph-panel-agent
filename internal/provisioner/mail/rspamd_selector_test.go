package mail

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// uclDoubleQuotedValue reads one UCL double-quoted string starting at the
// opening quote in s and returns its unescaped value and the text after
// the closing quote. It understands the escapes rspamdQuoteString emits.
func uclDoubleQuotedValue(t *testing.T, s string) (value, rest string) {
	t.Helper()
	require.True(t, strings.HasPrefix(s, `"`), "expected opening quote in %q", s)
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			require.Less(t, i+1, len(s), "dangling escape in %q", s)
			i++
			b.WriteByte(s[i])
		case '"':
			return b.String(), s[i+1:]
		default:
			b.WriteByte(s[i])
		}
	}
	t.Fatalf("unterminated UCL string in %q", s)
	return "", ""
}

func TestRspamdSelectorArgQuotesPlainValues(t *testing.T) {
	arg, err := rspamdSelectorArg("alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "'alice@example.com'", arg)
}

// rspamd's selector grammar keeps backslash sequences verbatim, so a
// value carrying a quote, a backslash, or a line break cannot be matched
// by any escaped form and must be refused rather than rendered.
func TestRspamdSelectorArgRejectsValuesTheGrammarCannotCarry(t *testing.T) {
	for _, value := range []string{
		"o'brien@example.com",
		`a\b@example.com`,
		"a\nb@example.com",
		"a\rb@example.com",
		"a\fb@example.com",
		"a\x00b@example.com",
		"${CONFDIR}@example.com",
	} {
		t.Run(value, func(t *testing.T) {
			_, err := rspamdSelectorArg(value)
			require.Error(t, err)
		})
	}
}

// A double quote is legal inside a single-quoted selector argument but
// ends the UCL string the selector lives in, so it must be escaped for
// UCL and read back unchanged.
func TestRspamdUserSelectorEscapesForUCL(t *testing.T) {
	rendered, err := rspamdUserSelector([]string{`a"b@example.com`, "c@example.com"})
	require.NoError(t, err)

	line := `selector = "` + rendered + `";`
	value, rest := uclDoubleQuotedValue(t, strings.TrimPrefix(line, "selector = "))
	assert.Equal(t, `user.lower.in('a"b@example.com','c@example.com')`, value)
	assert.Equal(t, ";", rest, "the selector string must end at its own closing quote")
}

func TestRspamdUserSelectorRejectsUnrepresentableUser(t *testing.T) {
	_, err := rspamdUserSelector([]string{"alice@example.com", "o'brien@example.com"})
	require.Error(t, err)
}

func TestTenantRatelimitFragmentRejectsQuoteInMailbox(t *testing.T) {
	_, err := tenantRatelimitFragment(&provisioner.TenantInfo{
		Username: "alice",
		Limits:   provisioner.ResourceLimits{OutboundMailPerHour: 10},
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com"},
			{Address: `x";evil = "y@example.com`},
		},
	})
	require.Error(t, err)
}

func TestTenantRatelimitFragmentRendersCanonicalMailboxes(t *testing.T) {
	fragment, err := tenantRatelimitFragment(&provisioner.TenantInfo{
		Username: "alice",
		Limits:   provisioner.ResourceLimits{OutboundMailPerHour: 10},
		Emails: []provisioner.EmailInfo{
			{Address: " Bob@Example.com "},
			{Address: "alice@example.com"},
			{Address: "ALICE@example.com"},
		},
	})
	require.NoError(t, err)
	assert.Contains(t, fragment, `selector = "user.lower.in('alice@example.com','bob@example.com')";`)
	assert.Contains(t, fragment, "burst = 20;")
	assert.Contains(t, fragment, `rate = "10 / 1h";`)
}
