package host

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// The tenant firewall refuses the milter ports by number, so the ports host
// bootstrap renders must be the ones platform names.
func TestMailRenderingUsesTheFirewalledPorts(t *testing.T) {
	assert.Contains(t, opendkimSnippet, fmt.Sprintf("inet:%d@127.0.0.1\n", platform.OpenDKIMMilterPort))
	assert.Contains(t, rspamdMilterConf, fmt.Sprintf("bind_socket = \"127.0.0.1:%d\";\n", platform.RspamdProxyPort))
	var milters string
	for _, setting := range postfixSettings(true) {
		if setting[0] == "smtpd_milters" {
			milters = setting[1]
		}
	}
	assert.Equal(t, fmt.Sprintf("inet:127.0.0.1:%d,inet:127.0.0.1:%d", platform.OpenDKIMMilterPort, platform.RspamdProxyPort), milters)
	assert.Contains(t, platform.TenantBlockedTCPPorts, platform.SMTPPort)
}
