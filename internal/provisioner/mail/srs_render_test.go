package mail

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A mailbox kept on a domain the tenant no longer owns is excluded by its
// exact address; every regexp metacharacter in it is quoted, and bare
// usernames are left out.
func TestRenderSRSExcludeQuotesAddresses(t *testing.T) {
	got := renderSRSExclude("alpha\talpha,@alpha.example,a.b+c@old.example\nbeta\tbeta,@alpha.example\n")
	assert.Equal(t, `/^(.*@alpha\.example)$/ $1`+"\n"+`/^(a\.b\+c@old\.example)$/ $1`+"\n", got)

	exact := regexp.MustCompile(`^(a\.b\+c@old\.example)$`)
	assert.True(t, exact.MatchString("a.b+c@old.example"))
	assert.False(t, exact.MatchString("aXb+c@old.example"))
	assert.False(t, exact.MatchString("x.a.b+c@old.example"))
	assert.Empty(t, renderSRSExclude(""))
}
