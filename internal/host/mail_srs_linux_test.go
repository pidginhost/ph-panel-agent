//go:build linux

package host

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSRSLiveE2E runs ensureSRS against the installed postsrsd and Postfix
// on a bootstrapped mail node: a sender is rewritten to the node hostname
// and back, a tampered address is refused, and Postfix accepts a bounce to
// a valid SRS address at RCPT while refusing a forged one.
func TestSRSLiveE2E(t *testing.T) {
	if os.Getenv("PHPANEL_MAIL_E2E") != "1" {
		t.Skip("set PHPANEL_MAIL_E2E=1 to run the live SRS test")
	}
	if os.Geteuid() != 0 {
		t.Skip("live SRS test requires root to configure postsrsd and Postfix")
	}
	ctx := context.Background()
	out, _ := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Version}", "postsrsd").Output()
	major := postsrsdMajor(string(out))
	if major == 0 {
		t.Skipf("no supported postsrsd installed: %q", out)
	}

	require.NoError(t, ensureSRS(ctx))
	maps := srsMapsFor(major)
	assert.Contains(t, postconfValue(t, "sender_canonical_maps"), "regexp:/etc/phpanel/mail/srs_exclude, "+maps.forward)
	assert.Equal(t, maps.reverse, postconfValue(t, "recipient_canonical_maps"))
	assert.Equal(t, maps.reverse, postconfValue(t, "lmtp_generic_maps"))
	domain := strings.ToLower(postconfValue(t, "myhostname"))
	reverse := maps.reverse
	if major == 2 {
		reverse = strings.TrimSuffix(maps.probe, "forward") + "reverse"
	}

	srs, ok := postmapQuery(t, "alice@ext.example", maps.probe)
	require.True(t, ok)
	require.True(t, strings.HasPrefix(srs, "SRS0="))
	require.True(t, strings.HasSuffix(srs, "@"+domain))
	back, ok := postmapQuery(t, srs, reverse)
	require.True(t, ok)
	assert.Equal(t, "alice@ext.example", back)

	// SRS0=HHHH=TT=ext.example=alice@host: change the hash.
	parts := strings.SplitN(srs, "=", 3)
	require.Len(t, parts, 3)
	require.Len(t, parts[1], 4)
	hash := []byte(parts[1])
	// Keep the address syntactically valid even when the hash starts
	// with A. Flipping its low bit would introduce another @.
	if hash[0] == '0' {
		hash[0] = '1'
	} else {
		hash[0] = '0'
	}
	forged := parts[0] + "=" + string(hash) + "=" + parts[2]
	_, ok = postmapQuery(t, forged, reverse)
	assert.False(t, ok, "a tampered SRS address must not reverse")

	// The node's own addresses are never rewritten (1.x answers with the
	// address itself, 2.x with not found), so cleanup's canonical loop
	// stops after one round.
	if own, ok := postmapQuery(t, "root@"+domain, maps.probe); ok {
		assert.Equal(t, "root@"+domain, own)
	}

	require.NoError(t, exec.CommandContext(ctx, "postfix", "reload").Run())
	time.Sleep(2 * time.Second)
	assert.Equal(t, "250", smtpRCPT(t, srs), "a bounce to a valid SRS address is accepted")
	assert.Equal(t, "550", smtpRCPT(t, forged), "a forged SRS address is refused")
}

func postconfValue(t *testing.T, key string) string {
	t.Helper()
	out, err := exec.Command("postconf", "-h", key).Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}

func postmapQuery(t *testing.T, key, table string) (string, bool) {
	t.Helper()
	out, err := exec.Command("postmap", "-q", key, table).Output()
	if err != nil {
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Equal(t, 1, exit.ExitCode(), "postmap lookup failed")
		require.Zero(t, len(exit.Stderr), "postmap reported a lookup error")
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// smtpRCPT returns the reply code Postfix gives a null-sender RCPT, as a
// bounce arrives.
func smtpRCPT(t *testing.T, rcpt string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:25", 10*time.Second)
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
	r := bufio.NewReader(conn)
	reply := func() string {
		var line string
		for {
			l, err := r.ReadString('\n')
			require.NoError(t, err)
			line = l
			require.GreaterOrEqual(t, len(l), 4)
			if l[3] != '-' {
				break
			}
		}
		return line
	}
	send := func(cmd string) string {
		_, err := conn.Write([]byte(cmd + "\r\n"))
		require.NoError(t, err)
		return reply()
	}
	require.True(t, strings.HasPrefix(reply(), "220"))
	require.True(t, strings.HasPrefix(send("EHLO srs-e2e.example"), "250"))
	require.True(t, strings.HasPrefix(send("MAIL FROM:<>"), "250"))
	got := send("RCPT TO:<" + rcpt + ">")
	send("QUIT")
	return got[:3]
}
