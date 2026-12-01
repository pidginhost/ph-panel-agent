package host

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadHostCertDNSServers(t *testing.T) {
	dir := t.TempDir()
	preferred := filepath.Join(dir, "resolved.conf")
	fallback := filepath.Join(dir, "resolv.conf")
	fallbackWithStub := filepath.Join(dir, "resolv-with-stub.conf")
	stubOnly := filepath.Join(dir, "resolv-stub-only.conf")
	require.NoError(t, os.WriteFile(preferred, []byte("nameserver 203.0.113.53\n"), 0600))
	require.NoError(t, os.WriteFile(fallback, []byte("nameserver 198.51.100.53\n"), 0600))
	require.NoError(t, os.WriteFile(fallbackWithStub, []byte("nameserver 127.0.0.53\nnameserver 198.51.100.53\n"), 0600))
	require.NoError(t, os.WriteFile(stubOnly, []byte("nameserver 127.0.0.53\nnameserver 127.0.0.54\nnameserver ::ffff:127.0.0.53\n"), 0600))

	tests := []struct {
		name    string
		paths   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "prefers systemd upstream resolver file",
			paths: []string{preferred, fallback},
			want:  []string{"203.0.113.53:53"},
		},
		{
			name:  "falls back when preferred file is absent",
			paths: []string{filepath.Join(dir, "missing"), fallback},
			want:  []string{"198.51.100.53:53"},
		},
		{
			name:  "ignores systemd stub in fallback file",
			paths: []string{filepath.Join(dir, "missing"), fallbackWithStub},
			want:  []string{"198.51.100.53:53"},
		},
		{
			name:    "rejects fallback containing only systemd stub",
			paths:   []string{filepath.Join(dir, "missing"), stubOnly},
			wantErr: true,
		},
		{
			name:    "fails when no resolver configuration is readable",
			paths:   []string{filepath.Join(dir, "missing")},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := loadHostCertDNSServers(tc.paths)
			require.Equal(t, tc.wantErr, err != nil, "err = %v", err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestDNSResponseAddresses(t *testing.T) {
	msg := &dns.Msg{Answer: []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "mail.example.test.", Rrtype: dns.TypeCNAME}, Target: "edge.example.test."},
		&dns.A{Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeA}, A: net.ParseIP("203.0.113.10")},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeAAAA}, AAAA: net.ParseIP("2001:db8::10")},
	}}

	assert.Equal(t, []string{"203.0.113.10", "2001:db8::10"}, dnsResponseAddresses(msg))
	assert.Nil(t, dnsResponseAddresses(nil))
}
