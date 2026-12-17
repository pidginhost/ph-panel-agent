package mail_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
)

// fakeMaster answers postconf -M, -M name/type=entry and -MX name/type
// against an in-memory master.cf.
type fakeMaster struct {
	mu       sync.Mutex
	services map[string]string
}

func (f *fakeMaster) handle(args []string) (platform.CmdResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(args) == 1 && args[0] == "-M":
		lines := []string{"smtp      inet  n       -       y       -       -       smtpd"}
		for _, entry := range f.services {
			lines = append(lines, entry)
		}
		sort.Strings(lines)
		return platform.CmdResult{Stdout: strings.Join(lines, "\n") + "\n"}, nil
	case len(args) == 2 && args[0] == "-M":
		key, entry, _ := strings.Cut(args[1], "=")
		f.services[key] = entry
		return platform.CmdResult{}, nil
	case len(args) == 2 && args[0] == "-MX":
		delete(f.services, args[1])
		return platform.CmdResult{}, nil
	}
	return platform.CmdResult{ExitCode: 1, Stderr: "unexpected postconf " + strings.Join(args, " ")}, nil
}

func dedicatedMailTenant(helo string, ips ...string) *provisioner.TenantInfo {
	t := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", Aliases: []string{"example.net"}},
		},
		Subdomains: []provisioner.SubdomainInfo{{Name: "blog.example.com"}},
	}
	if len(ips) > 0 {
		t.Addresses = &provisioner.TenantAddresses{HELOName: helo, DefaultDomain: "example.com"}
		for _, ip := range ips {
			t.Addresses.IPs = append(t.Addresses.IPs, netip.MustParseAddr(ip))
		}
	}
	return t
}

func newDedicatedMail(t *testing.T, local ...string) (*mail.Provisioner, *platform.MockExecutor, *fakeMaster, string) {
	t.Helper()
	dataDir := t.TempDir()
	exec := newMockExec()
	master := &fakeMaster{services: map[string]string{}}
	exec.RegisterFunc("postconf", master.handle)
	var addrs []netip.Addr
	for _, a := range local {
		addrs = append(addrs, netip.MustParseAddr(a))
	}
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(t.TempDir()), mail.WithHostAddresses(func() []netip.Addr { return addrs }))
	return p, exec, master, dataDir
}

func callIndex(history []platform.CmdRecord, command, argSuffix string) int {
	for i, rec := range history {
		if rec.Command == command && len(rec.Args) > 0 && strings.HasSuffix(rec.Args[len(rec.Args)-1], argSuffix) {
			return i
		}
	}
	return -1
}

func TestDedicatedAddressSendsMailFromIt(t *testing.T) {
	p, exec, master, dataDir := newDedicatedMail(t, "203.0.113.5", "198.51.100.10", "2001:db8::10")
	res, err := p.Provision(context.Background(), dedicatedMailTenant("mx1.example.com", "198.51.100.10", "2001:db8::10"))
	require.NoError(t, err)
	assert.Empty(t, res.Messages)

	assert.Equal(t, map[string]string{
		"ph_ip_c633640a/unix": "ph_ip_c633640a unix - - n - - smtp -o smtp_bind_address=198.51.100.10 -o smtp_bind_address6=2001:db8::10 -o smtp_helo_name=mx1.example.com",
	}, master.services)
	rows, err := os.ReadFile(filepath.Join(dataDir, "sender_transport"))
	require.NoError(t, err)
	assert.Equal(t, "@blog.example.com\tph_ip_c633640a:\n@example.com\tph_ip_c633640a:\n@example.net\tph_ip_c633640a:\n", string(rows))

	history := exec.History()
	added := callIndex(history, "postconf", "smtp_helo_name=mx1.example.com")
	published := callIndex(history, "postmap", "/sender_transport")
	require.GreaterOrEqual(t, added, 0)
	assert.Less(t, added, published, "the transport exists before the map names it")

	// A converged pass reads master.cf but changes nothing.
	before := len(exec.History())
	res, err = p.Provision(context.Background(), dedicatedMailTenant("mx1.example.com", "198.51.100.10", "2001:db8::10"))
	require.NoError(t, err)
	assert.Zero(t, res.Changed)
	for _, rec := range exec.History()[before:] {
		if rec.Command == "postconf" {
			assert.Equal(t, []string{"-M"}, rec.Args)
		}
	}

	// Releasing the address drops the map rows before the transport.
	before = len(exec.History())
	_, err = p.Provision(context.Background(), dedicatedMailTenant(""))
	require.NoError(t, err)
	assert.Empty(t, master.services)
	rows, err = os.ReadFile(filepath.Join(dataDir, "sender_transport"))
	require.NoError(t, err)
	assert.Empty(t, string(rows))
	history = exec.History()[before:]
	assert.Less(t, callIndex(history, "postmap", "/sender_transport"), callIndex(history, "postconf", "ph_ip_c633640a/unix"))

	// With nothing left to manage master.cf is not read again.
	before = len(exec.History())
	_, err = p.Provision(context.Background(), dedicatedMailTenant(""))
	require.NoError(t, err)
	assert.Zero(t, commandCount(exec.History()[before:], "postconf"))
}

func TestDedicatedAddressMailStaysSharedWhenUnusable(t *testing.T) {
	for _, tc := range []struct {
		name  string
		helo  string
		local []string
		want  string
	}{
		{"no reverse DNS name", "", []string{"198.51.100.10"}, "has no reverse DNS name"},
		{"address not on the host", "mx1.example.com", []string{"203.0.113.5"}, "198.51.100.10: the address is not on this host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, exec, master, dataDir := newDedicatedMail(t, tc.local...)
			res, err := p.Provision(context.Background(), dedicatedMailTenant(tc.helo, "198.51.100.10"))
			require.NoError(t, err)
			require.Len(t, res.Messages, 1)
			assert.Contains(t, res.Messages[0], tc.want)
			assert.Empty(t, master.services)
			assert.Zero(t, commandCount(exec.History(), "postconf"))
			rows, err := os.ReadFile(filepath.Join(dataDir, "sender_transport"))
			require.NoError(t, err)
			assert.Empty(t, string(rows))
		})
	}
}

func TestDedicatedAddressBindsOnlyPresentFamily(t *testing.T) {
	p, _, master, _ := newDedicatedMail(t, "198.51.100.10")
	res, err := p.Provision(context.Background(), dedicatedMailTenant("mx1.example.com", "198.51.100.10", "2001:db8::10"))
	require.NoError(t, err)
	require.Len(t, res.Messages, 1)
	assert.Contains(t, res.Messages[0], "2001:db8::10")
	assert.Equal(t, "ph_ip_c633640a unix - - n - - smtp -o smtp_bind_address=198.51.100.10 -o smtp_address_preference=ipv4 -o smtp_helo_name=mx1.example.com",
		master.services["ph_ip_c633640a/unix"])
}

func TestDedicatedTransportRemovedWithAccount(t *testing.T) {
	p, _, master, _ := newDedicatedMail(t, "198.51.100.10")
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.HomeDir = t.TempDir()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Len(t, master.services, 1)
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Empty(t, master.services)
}

func TestDedicatedTransportFailedFirstPublish(t *testing.T) {
	p, exec, master, dir := newDedicatedMail(t, "198.51.100.10")
	exec.RegisterFunc("postmap", func(args []string) (platform.CmdResult, error) {
		if filepath.Base(args[0]) == "sender_transport" {
			return platform.CmdResult{ExitCode: 1}, nil
		}
		return platform.CmdResult{}, nil
	})
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.HomeDir = t.TempDir()
	_, err := p.Provision(t.Context(), tenant)
	require.ErrorContains(t, err, "postmap")
	require.Len(t, master.services, 1)
	// Restart and delete the account instead of retrying the assignment.
	exec.RegisterFunc("postmap", func([]string) (platform.CmdResult, error) { return platform.CmdResult{}, nil })
	_, err = mail.NewProvisioner(exec, dir, mail.WithVmailHome(t.TempDir())).Deprovision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Empty(t, master.services)
}

func TestDedicatedTransportBrokenFragment(t *testing.T) {
	for _, kind := range []string{"missing", "missing rows", "unreadable", "mismatched", "split service"} {
		t.Run(kind, func(t *testing.T) {
			p, exec, master, dir := newDedicatedMail(t, "198.51.100.10")
			_, err := p.Provision(t.Context(), dedicatedMailTenant("mx1.example.com", "198.51.100.10"))
			require.NoError(t, err)
			file := "smtp_transports"
			if kind == "missing rows" {
				file = "sender_transport"
			}
			path := filepath.Join(dir, "tenants", "alice", file)
			require.NoError(t, os.Remove(path))
			switch kind {
			case "unreadable":
				require.NoError(t, os.Mkdir(path, 0700))
			case "split service":
				require.NoError(t, os.WriteFile(path, []byte("ph_ip_c633640a unix - - n - - smtp\n-o smtp_bind_address=198.51.100.10 -o smtp_address_preference=ipv4 -o smtp_helo_name=mx1.example.com\n"), 0600))
			case "mismatched":
				require.NoError(t, os.WriteFile(path, []byte("ph_ip_c633640b unix - - n - - smtp -o smtp_bind_address=198.51.100.11 -o smtp_address_preference=ipv4 -o smtp_helo_name=mx2.example.com\n"), 0600))
			}
			before := len(exec.History())
			_, err = p.Provision(t.Context(), &provisioner.TenantInfo{Username: "bob", HomeDir: "/home/bob"})
			require.Error(t, err)
			assert.Len(t, master.services, 1)
			assert.Empty(t, exec.History()[before:])
		})
	}
}

func TestDedicatedTransportPreservesOtherServices(t *testing.T) {
	p, _, master, _ := newDedicatedMail(t, "198.51.100.10")
	const service = "ph_ip_archive unix - - n - - smtp"
	master.services["ph_ip_archive/unix"] = service
	_, err := p.Provision(t.Context(), dedicatedMailTenant("mx1.example.com", "198.51.100.10"))
	require.NoError(t, err)
	assert.Equal(t, service, master.services["ph_ip_archive/unix"])
}

func TestDedicatedTransportSenderOwnership(t *testing.T) {
	for _, first := range []bool{false, true} {
		p, _, _, _ := newDedicatedMail(t, "198.51.100.10")
		dedicated := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
		shared := &provisioner.TenantInfo{Username: "bob", HomeDir: "/home/bob", Domains: []provisioner.DomainInfo{{Name: "example.net"}}, Forwarders: []provisioner.EmailForwarderInfo{{Source: "user@example.net", Destination: "mail@example.org"}}}
		if first {
			dedicated, shared = shared, dedicated
		}
		_, err := p.Provision(t.Context(), dedicated)
		require.NoError(t, err)
		_, err = p.Provision(t.Context(), shared)
		require.ErrorContains(t, err, "duplicate")
	}
}

func TestDedicatedTransportUnverifiedSuspension(t *testing.T) {
	p, _, master, _ := newDedicatedMail(t, "198.51.100.10")
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.HomeDir = t.TempDir()
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	tenant.Addresses = nil
	_, err = p.Suspend(t.Context(), tenant)
	require.ErrorContains(t, err, "account not verified")
	require.Len(t, master.services, 1)
}

func TestDedicatedTransportRefusesUnmanagedCollision(t *testing.T) {
	p, _, master, _ := newDedicatedMail(t, "198.51.100.10")
	const service = "ph_ip_c633640a unix - - n - - smtp"
	master.services["ph_ip_c633640a/unix"] = service
	_, err := p.Provision(t.Context(), dedicatedMailTenant("mx1.example.com", "198.51.100.10"))
	require.ErrorContains(t, err, "unmanaged")
	assert.Equal(t, service, master.services["ph_ip_c633640a/unix"])
}

func TestDedicatedTransportWithoutDomains(t *testing.T) {
	p, _, master, _ := newDedicatedMail(t, "198.51.100.10")
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.Domains = nil
	tenant.Subdomains = nil
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Empty(t, master.services)
}

// The sender map routes every sender of a domain, whoever it is, so an
// unverified domain must not name the tenant's address nor claim the
// domain against its verified owner.
func TestDedicatedTransportSkipsUnverifiedDomains(t *testing.T) {
	p, _, master, dataDir := newDedicatedMail(t, "198.51.100.10")
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: "victim.example", Aliases: []string{"victim.example.org"}, MailUnverified: true})
	tenant.Subdomains = append(tenant.Subdomains, provisioner.SubdomainInfo{Name: "shop.victim.example"})
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	rows, err := os.ReadFile(filepath.Join(dataDir, "sender_transport"))
	require.NoError(t, err)
	assert.Equal(t, "@blog.example.com\tph_ip_c633640a:\n@example.com\tph_ip_c633640a:\n@example.net\tph_ip_c633640a:\n", string(rows))
	assert.Len(t, master.services, 1)

	owner := &provisioner.TenantInfo{Username: "bob", HomeDir: "/home/bob", Domains: []provisioner.DomainInfo{{Name: "victim.example"}},
		Forwarders: []provisioner.EmailForwarderInfo{{Source: "user@victim.example", Destination: "mail@example.org"}}}
	_, err = p.Provision(t.Context(), owner)
	require.NoError(t, err, "the verified owner keeps its domain")

	// With only unverified domains left nothing routes through the address.
	tenant.Domains, tenant.Subdomains = tenant.Domains[1:], tenant.Subdomains[1:]
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	rows, err = os.ReadFile(filepath.Join(dataDir, "sender_transport"))
	require.NoError(t, err)
	assert.Empty(t, string(rows))
	assert.Empty(t, master.services)
}

func TestDedicatedTransportDomainVerification(t *testing.T) {
	for _, tc := range []struct {
		name       string
		domains    []provisioner.DomainInfo
		subdomains []string
		want       string
	}{
		{
			name: "unverified duplicate revokes the whole domain",
			domains: []provisioner.DomainInfo{
				{Name: "example.com", Aliases: []string{"example.net"}},
				{Name: "EXAMPLE.COM.", MailUnverified: true},
			},
			subdomains: []string{"blog.example.com", "shop.example.net"},
		},
		{
			name: "aliases cannot restore unverified names",
			domains: []provisioner.DomainInfo{
				{Name: "example.com", Aliases: []string{"EXAMPLE.NET.", "shop.example.net", "other.example", "notexample.net"}},
				{Name: "example.net", Aliases: []string{"Other.Example."}, MailUnverified: true},
			},
			subdomains: []string{"other.example", "news.OTHER.EXAMPLE.", "blog.example.com"},
			want:       "@blog.example.com\tph_ip_c633640a:\n@example.com\tph_ip_c633640a:\n@notexample.net\tph_ip_c633640a:\n",
		},
		{
			name: "nearest verified domain",
			domains: []provisioner.DomainInfo{
				{Name: "EXAMPLE.COM.", MailUnverified: true},
				{Name: "team.example.com"},
			},
			subdomains: []string{"blog.example.com", "Blog.Team.Example.Com."},
			want:       "@blog.team.example.com\tph_ip_c633640a:\n@team.example.com\tph_ip_c633640a:\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, master, dir := newDedicatedMail(t, "198.51.100.10")
			tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
			tenant.Domains, tenant.Subdomains = tc.domains, nil
			for _, name := range tc.subdomains {
				tenant.Subdomains = append(tenant.Subdomains, provisioner.SubdomainInfo{Name: name})
			}
			_, err := p.Provision(t.Context(), tenant)
			require.NoError(t, err)
			assert.Equal(t, tc.want, readMailFile(t, dir, "sender_transport"))
			assert.Equal(t, tc.want == "", len(master.services) == 0)
			_, err = p.Provision(t.Context(), &provisioner.TenantInfo{
				Username: "bob", HomeDir: t.TempDir(), Domains: []provisioner.DomainInfo{{Name: "example.net"}},
				Forwarders: []provisioner.EmailForwarderInfo{{Source: "info@example.net", Destination: "mail@example.org"}},
			})
			require.NoError(t, err)
		})
	}
}

func TestDedicatedTransportVerificationLifecycle(t *testing.T) {
	p, _, master, dir := newDedicatedMail(t, "198.51.100.10")
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.Subdomains = append(tenant.Subdomains, provisioner.SubdomainInfo{Name: "news.example.net"})
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	initial := readMailFile(t, dir, "sender_transport")
	require.Contains(t, initial, "@news.example.net")
	tenant.Domains[0].MailUnverified = true
	_, err = p.Suspend(t.Context(), tenant)
	require.ErrorContains(t, err, "account not verified")
	assert.Equal(t, initial, readMailFile(t, dir, "sender_transport"))
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Empty(t, readMailFile(t, dir, "sender_transport"))
	assert.Empty(t, master.services)

	// A domain deletion can arrive before its subdomain deletions.
	domains := tenant.Domains
	tenant.Domains = nil
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Empty(t, readMailFile(t, dir, "sender_transport"))
	assert.Empty(t, master.services)
	tenant.Domains = domains
	tenant.Domains[0].MailUnverified = false
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Equal(t, initial, readMailFile(t, dir, "sender_transport"))
}

func TestDedicatedTransportSuspensionWithRetainedMailbox(t *testing.T) {
	p, _, _, dir := newDedicatedMail(t, "198.51.100.10")
	tenant := senderClaimTenant(t, "alpha", false)
	tenant.Addresses = dedicatedMailTenant("mx1.example.com", "198.51.100.10").Addresses
	tenant.Domains[0].MailUnverified = true
	tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: "example.com"})
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	tenant.Domains = tenant.Domains[1:]
	tenant.Domains[0].Aliases = []string{"ALPHA.EXAMPLE."}
	tenant.Subdomains = []provisioner.SubdomainInfo{{Name: "blog.alpha.example"}}
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Equal(t, "@example.com\tph_ip_c633640a:\n", readMailFile(t, dir, "sender_transport"))
	tenant.UID, tenant.GID = 0, 0
	_, err = p.Suspend(t.Context(), tenant)
	require.NoError(t, err, "suspension must agree with the published plan")
}

func TestDedicatedTransportNoEligibleSenders(t *testing.T) {
	for _, helo := range []string{"", "mx1.example.com"} {
		t.Run("helo="+helo, func(t *testing.T) {
			p, _, master, _ := newDedicatedMail(t)
			tenant := dedicatedMailTenant(helo, "198.51.100.10")
			tenant.Domains[0].MailUnverified = true
			result, err := p.Provision(t.Context(), tenant)
			require.NoError(t, err)
			assert.Empty(t, result.Messages, "no mail to fall back to the shared address")
			assert.Empty(t, master.services)
		})
	}
}

func TestDedicatedTransportRejectsMalformedSubdomain(t *testing.T) {
	p, _, master, dir := newDedicatedMail(t, "198.51.100.10")
	tenant := dedicatedMailTenant("mx1.example.com", "198.51.100.10")
	tenant.Subdomains[0].Name = "bad name"
	_, err := p.Provision(t.Context(), tenant)
	require.ErrorContains(t, err, "invalid domain")
	assert.Empty(t, master.services)
	assert.NoDirExists(t, filepath.Join(dir, "tenants", "alice"))
}
