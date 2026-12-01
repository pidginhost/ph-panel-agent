package mail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// TestWriteMTASTSFragment writes one "domain<TAB>mode" line per local
// mail domain with MTA-STS enabled, skipping disabled, remote-routed,
// and unset domains. The host layer aggregates these fragments into
// the policy manifest.
func TestWriteMTASTSFragment(t *testing.T) {
	td := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "testing"},
			{Name: "secure.org", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "enforce"},
			{Name: "MixedCase.Example.", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "Testing"},
			{Name: "off.net", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "none"},
			{Name: "unset.net", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: ""},
			{Name: "remote.io", MailRouting: provisioner.MailRoutingRemote, MTASTSMode: "enforce"},
		},
	}

	if _, err := writeMTASTSFragment(td, tenant); err != nil {
		t.Fatalf("writeMTASTSFragment: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(td, mtaSTSFragmentFile))
	if err != nil {
		t.Fatal(err)
	}
	body := string(got)

	if !strings.Contains(body, "example.com\ttesting\n") {
		t.Errorf("missing example.com testing line: %q", body)
	}
	if !strings.Contains(body, "secure.org\tenforce\n") {
		t.Errorf("missing secure.org enforce line: %q", body)
	}
	if !strings.Contains(body, "mixedcase.example\ttesting\n") {
		t.Errorf("missing normalized MixedCase.Example. testing line: %q", body)
	}
	for _, skip := range []string{"off.net", "unset.net", "remote.io"} {
		if strings.Contains(body, skip) {
			t.Errorf("domain %q should be excluded: %q", skip, body)
		}
	}
}

// TestWriteMTASTSFragment_EmptyWhenNoneEnabled writes an empty fragment
// (not absent) so the aggregate rebuild has a deterministic input.
func TestWriteMTASTSFragment_EmptyWhenNoneEnabled(t *testing.T) {
	td := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Domains: []provisioner.DomainInfo{
			{Name: "off.net", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "none"},
		},
	}
	if _, err := writeMTASTSFragment(td, tenant); err != nil {
		t.Fatalf("writeMTASTSFragment: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(td, mtaSTSFragmentFile))
	if err != nil {
		t.Fatalf("fragment should exist even when empty: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("want empty fragment, got %q", got)
	}
}

func TestWriteMTASTSFragmentRejectsUnsafeDomain(t *testing.T) {
	cases := []struct {
		name   string
		domain string
	}{
		{name: "path traversal", domain: "../escape.example"},
		{name: "slash", domain: "bad/slash.example"},
		{name: "empty label", domain: "bad..dots.example"},
		{name: "leading dot", domain: ".leading.example"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant := &provisioner.TenantInfo{
				Domains: []provisioner.DomainInfo{
					{Name: tc.domain, MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "enforce"},
				},
			}

			_, err := writeMTASTSFragment(t.TempDir(), tenant)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid mta-sts domain")
		})
	}
}
