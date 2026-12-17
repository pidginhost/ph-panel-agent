//go:build linux

package host

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMailSNILiveE2E publishes per-domain pairs to the installed Postfix
// and Dovecot and checks what clients see: the domain's certificate for
// mail.<domain>, the host certificate without SNI or for another name, the
// renewed certificate after a renewal, and the host certificate again
// after the domain leaves. Postfix and Dovecot must already present
// /etc/phpanel/certs/host.{crt,key}.
func TestMailSNILiveE2E(t *testing.T) {
	if os.Getenv("PHPANEL_MAIL_E2E") != "1" {
		t.Skip("set PHPANEL_MAIL_E2E=1 to run the live mail SNI test")
	}
	if os.Geteuid() != 0 {
		t.Skip("live mail SNI test requires root to configure Postfix and Dovecot")
	}
	ctx := context.Background()
	domains := []string{"alpha.example", "beta.example"}
	require.NoError(t, os.MkdirAll(mailCerts.certDir, 0o700))
	for _, d := range domains {
		writeLivePair(t, d, "mail."+d)
	}
	_, err := hostCommandOutput(ctx, "postconf", "-e", "tls_server_sni_maps=hash:"+mailCerts.sniMap)
	require.NoError(t, err)
	require.NoError(t, prepareMailSNI(ctx, filepath.Join(t.TempDir(), "none"), mailSNIServices{postfix: true}, false))
	require.NoError(t, syncMailSNI(ctx, domains, mailSNIServices{postfix: true, dovecot: true}))
	_, err = hostCommandOutput(ctx, "postfix", "reload")
	require.NoError(t, err)
	time.Sleep(2 * time.Second)

	hostCN := leafSubject(t, imapsCert(t, ""))
	assert.Equal(t, "mail.alpha.example", leafSubject(t, imapsCert(t, "mail.alpha.example")))
	assert.Equal(t, "mail.beta.example", leafSubject(t, imapsCert(t, "mail.beta.example")))
	assert.Equal(t, hostCN, leafSubject(t, imapsCert(t, "mail.other.example")))
	assert.Equal(t, "mail.alpha.example", leafSubject(t, smtpCert(t, "mail.alpha.example")))
	assert.Equal(t, hostCN, leafSubject(t, smtpCert(t, "")))
	info, err := os.Stat(mailCerts.sniMap + ".db")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Renewal: same names, new pair.
	require.NoError(t, markMailSNIPending(mailCerts.certDir))
	writeLivePair(t, "alpha.example", "mail.alpha.example renewed")
	require.NoError(t, syncMailSNI(ctx, domains, mailSNIServices{postfix: true, dovecot: true}))
	time.Sleep(2 * time.Second)
	assert.Equal(t, "mail.alpha.example renewed", leafSubject(t, imapsCert(t, "mail.alpha.example")))
	assert.Equal(t, "mail.alpha.example renewed", leafSubject(t, smtpCert(t, "mail.alpha.example")))

	// beta leaves the node: the default again, and its files are gone.
	require.NoError(t, syncMailSNI(ctx, domains[:1], mailSNIServices{postfix: true, dovecot: true}))
	time.Sleep(2 * time.Second)
	assert.Equal(t, hostCN, leafSubject(t, imapsCert(t, "mail.beta.example")))
	assert.Equal(t, hostCN, leafSubject(t, smtpCert(t, "mail.beta.example")))
	betaCert, _ := mailCertPaths(mailCerts.certDir, "beta.example")
	_, err = os.Stat(betaCert)
	assert.True(t, os.IsNotExist(err))

	// Dovecot still starts on what was published.
	_, err = hostCommandOutput(ctx, "systemctl", "restart", "dovecot")
	require.NoError(t, err)
	time.Sleep(time.Second)
	assert.Equal(t, "mail.alpha.example renewed", leafSubject(t, imapsCert(t, "mail.alpha.example")))
}

func writeLivePair(t *testing.T, domain, cn string) {
	t.Helper()
	certPEM, keyPEM := testCertPEM(t, cn, []string{"mail." + domain}, 60*24*time.Hour, true)
	cert, key := mailCertPaths(mailCerts.certDir, domain)
	require.NoError(t, installHostCert(cert, key, certPEM, keyPEM, func() {}))
}

func leafSubject(t *testing.T, state tls.ConnectionState) string {
	t.Helper()
	require.NotEmpty(t, state.PeerCertificates)
	return state.PeerCertificates[0].Subject.CommonName
}

func closeMailConn(t *testing.T, conn net.Conn) {
	t.Helper()
	assert.NoError(t, conn.Close())
}

func imapsCert(t *testing.T, serverName string) tls.ConnectionState {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:993",
		&tls.Config{ServerName: serverName, InsecureSkipVerify: true}) // #nosec G402 -- test reads the presented certificate only
	require.NoError(t, err)
	defer closeMailConn(t, conn)
	return conn.ConnectionState()
}

func smtpCert(t *testing.T, serverName string) tls.ConnectionState {
	t.Helper()
	raw, err := net.DialTimeout("tcp", "127.0.0.1:25", 5*time.Second)
	require.NoError(t, err)
	defer closeMailConn(t, raw)
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))
	r := bufio.NewReader(raw)
	readReply := func() string {
		var last string
		for {
			line, err := r.ReadString('\n')
			require.NoError(t, err)
			last = line
			if len(line) < 4 || line[3] != '-' {
				return last
			}
		}
	}
	readReply()
	_, err = raw.Write([]byte("EHLO client.example\r\n"))
	require.NoError(t, err)
	readReply()
	_, err = raw.Write([]byte("STARTTLS\r\n"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(readReply(), "220"))
	conn := tls.Client(raw, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) // #nosec G402 -- test reads the presented certificate only
	require.NoError(t, conn.Handshake())
	return conn.ConnectionState()
}
