package host

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
)

type mailCertFake struct {
	calls   []string
	failOn  string
	onCall  func(call string)
	doveErr bool
}

func (f *mailCertFake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, call)
	if f.onCall != nil {
		f.onCall(call)
	}
	if f.failOn != "" && strings.HasPrefix(call, f.failOn) {
		return []byte("boom"), errors.New("exit status 1")
	}
	if name == "postmap" && len(args) == 2 && args[0] == "-F" {
		_ = os.WriteFile(strings.TrimPrefix(args[1], "hash:")+".db", nil, 0o644)
	}
	if name == "doveconf" && f.doveErr {
		return []byte("doveconf: Fatal: Error in configuration file"), errors.New("exit status 89")
	}
	return nil, nil
}

func (f *mailCertFake) count(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func withMailCertFake(t *testing.T, f *mailCertFake) mailCertLayout {
	t.Helper()
	dir := t.TempDir()
	orig, origCmd, origFailures := mailCerts, hostCommandOutput, mailCertFailures
	mailCerts = mailCertLayout{
		certDir:    filepath.Join(dir, "certs", "mail"),
		sniMap:     filepath.Join(dir, "mail", "sni_map"),
		mtaConf:    filepath.Join(dir, "mail", "mta-sts.conf"),
		dovecotSNI: filepath.Join(dir, "dovecot", "99-phpanel_sni.conf"),
	}
	require.NoError(t, os.MkdirAll(mailCerts.certDir, 0o700))
	require.NoError(t, os.MkdirAll(filepath.Dir(mailCerts.sniMap), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(mailCerts.dovecotSNI), 0o755))
	hostCommandOutput = f.run
	mailCertFailures = map[string]time.Time{}
	origV24 := mailSNIDovecotV24
	mailSNIDovecotV24 = func(context.Context) bool { return false }
	t.Cleanup(func() {
		mailCerts, hostCommandOutput, mailCertFailures, mailSNIDovecotV24 = orig, origCmd, origFailures, origV24
	})
	return mailCerts
}

// installTestMailPair writes a pair for domain covering names, valid for days.
func installTestMailPair(t *testing.T, domain string, names []string, days int) {
	t.Helper()
	certPEM, keyPEM := testCertPEM(t, names[0], names, time.Duration(days)*24*time.Hour, true)
	cert, key := mailCertPaths(mailCerts.certDir, domain)
	require.NoError(t, os.WriteFile(cert, certPEM, 0o644))
	require.NoError(t, os.WriteFile(key, keyPEM, 0o600))
}

func TestReadMailDomainsNormalizesAndRejectsUnsafeNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains")
	require.NoError(t, os.WriteFile(path, []byte("# c\nAlpha.Example\tOK\nalpha.example OK\n../etc\nbad name\nbeta.example\n"), 0o644))
	got, err := readMailDomains(path)
	require.NoError(t, err)
	assert.Equal(t, []string{"alpha.example", "beta.example"}, got)
	got, err = readMailDomains(filepath.Join(t.TempDir(), "missing"))
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestRenderPostfixSNIMapListsKeyBeforeChain(t *testing.T) {
	pairs := []mailCertPair{
		{domain: "alpha.example", cert: "/c/alpha.example.crt", key: "/c/alpha.example.key"},
		{domain: "beta.example", cert: "/c/beta.example.crt", key: "/c/beta.example.key"},
	}
	assert.Equal(t,
		"# Managed by phpanel-agent.\n"+
			"mail.alpha.example /c/alpha.example.key /c/alpha.example.crt\n"+
			"mail.beta.example /c/beta.example.key /c/beta.example.crt\n",
		renderPostfixSNIMap(pairs))
}

func TestDovecotSNIConfSortsAfterTheMainSnippet(t *testing.T) {
	sni, main := filepath.Base(mailCerts.dovecotSNI), filepath.Base(dovecotConfFile)
	assert.Greater(t, sni, main, "byte order")
	strip := func(s string) string { return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s) }
	assert.Greater(t, strip(sni), strip(main), "locale order ignores punctuation")
}

func TestRenderDovecotSNIConfBothSyntaxes(t *testing.T) {
	pairs := []mailCertPair{{domain: "alpha.example", cert: "/c/a.crt", key: "/c/a.key"}}
	v23 := renderDovecotSNIConf(pairs, false)
	assert.Contains(t, v23, "local_name mail.alpha.example {\n  ssl_cert = </c/a.crt\n  ssl_key = </c/a.key\n}\n")
	v24 := renderDovecotSNIConf(pairs, true)
	assert.Contains(t, v24, "local_name mail.alpha.example {\n  ssl_server_cert_file = /c/a.crt\n  ssl_server_key_file = /c/a.key\n}\n")
	assert.NotContains(t, renderDovecotSNIConf(nil, true), "local_name")
}

func TestInstalledMailCertPairsListsOnlyUsablePairs(t *testing.T) {
	withMailCertFake(t, &mailCertFake{})
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example", "mta-sts.alpha.example"}, 60)
	installTestMailPair(t, "wrong.example", []string{"mail.other.example"}, 60)
	cert, _ := mailCertPaths(mailCerts.certDir, "nokey.example")
	certPEM, _ := testCertPEM(t, "mail.nokey.example", []string{"mail.nokey.example"}, 60*24*time.Hour, true)
	require.NoError(t, os.WriteFile(cert, certPEM, 0o644))

	pairs := installedMailCertPairs(mailCerts.certDir, []string{"alpha.example", "wrong.example", "nokey.example", "missing.example"})
	require.Len(t, pairs, 1)
	assert.Equal(t, "alpha.example", pairs[0].domain)
}

func TestSyncMailSNIPublishesInstalledPairsAndReloadsOnce(t *testing.T) {
	f := &mailCertFake{}
	withMailCertFake(t, f)
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)

	require.NoError(t, syncMailSNI(context.Background(), []string{"alpha.example", "beta.example"}, mailSNIServices{postfix: true, dovecot: true}))

	body, err := os.ReadFile(mailCerts.sniMap)
	require.NoError(t, err)
	assert.Contains(t, string(body), "mail.alpha.example ")
	assert.NotContains(t, string(body), "beta.example")
	info, err := os.Stat(mailCerts.sniMap)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the map names private keys")
	conf, err := os.ReadFile(mailCerts.dovecotSNI)
	require.NoError(t, err)
	assert.Contains(t, string(conf), "local_name mail.alpha.example {")

	assert.Equal(t, 1, f.count("postmap -F hash:"+mailCerts.sniMap))
	assert.Equal(t, 1, f.count("doveconf -n"))
	assert.Equal(t, 1, f.count("systemctl try-reload-or-restart postfix"))
	assert.Equal(t, 1, f.count("systemctl try-reload-or-restart dovecot"))

	// Nothing changed: no map rebuild, no reload.
	f.calls = nil
	require.NoError(t, syncMailSNI(context.Background(), []string{"alpha.example"}, mailSNIServices{postfix: true, dovecot: true}))
	assert.Empty(t, f.calls)
}

func TestSyncMailSNIRebuildsTheMapAfterARenewal(t *testing.T) {
	f := &mailCertFake{}
	withMailCertFake(t, f)
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)
	services := mailSNIServices{postfix: true, dovecot: true}
	require.NoError(t, syncMailSNI(context.Background(), []string{"alpha.example"}, services))

	// A renewal changes only the files: the map text stays the same, but
	// the compiled map holds the old certificate until postmap -F runs.
	require.NoError(t, markMailSNIPending(mailCerts.certDir))
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 80)
	f.calls = nil
	require.NoError(t, syncMailSNI(context.Background(), []string{"alpha.example"}, services))
	assert.Equal(t, 1, f.count("postmap -F hash:"+mailCerts.sniMap))
	assert.Equal(t, 1, f.count("systemctl try-reload-or-restart postfix"))
	assert.Equal(t, 1, f.count("systemctl try-reload-or-restart dovecot"))
	_, err := os.Stat(mailSNIPendingMarker(mailCerts.certDir))
	assert.True(t, os.IsNotExist(err), "a completed reload clears the marker")
}

func TestSyncMailSNIKeepsThePendingMarkerWhenAReloadFails(t *testing.T) {
	f := &mailCertFake{failOn: "systemctl try-reload-or-restart dovecot"}
	withMailCertFake(t, f)
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)
	require.NoError(t, markMailSNIPending(mailCerts.certDir))

	err := syncMailSNI(context.Background(), []string{"alpha.example"}, mailSNIServices{postfix: true, dovecot: true})
	require.Error(t, err)
	_, statErr := os.Stat(mailSNIPendingMarker(mailCerts.certDir))
	assert.NoError(t, statErr, "the next pass must retry the reload")
}

func TestSyncMailSNIRestoresDovecotConfigThatFailsValidation(t *testing.T) {
	f := &mailCertFake{}
	withMailCertFake(t, f)
	require.NoError(t, os.WriteFile(mailCerts.dovecotSNI, []byte("# previous\n"), 0o644))
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)
	f.doveErr = true

	err := syncMailSNI(context.Background(), []string{"alpha.example"}, mailSNIServices{dovecot: true})
	require.Error(t, err)
	conf, readErr := os.ReadFile(mailCerts.dovecotSNI)
	require.NoError(t, readErr)
	assert.Equal(t, "# previous\n", string(conf))
	assert.Zero(t, f.count("systemctl try-reload-or-restart dovecot"))

	// Without a previous file, a rejected one is removed.
	require.NoError(t, os.Remove(mailCerts.dovecotSNI))
	require.Error(t, syncMailSNI(context.Background(), []string{"alpha.example"}, mailSNIServices{dovecot: true}))
	_, statErr := os.Stat(mailCerts.dovecotSNI)
	assert.True(t, os.IsNotExist(statErr))
}

func TestSyncMailSNIRemovesPairsOfDomainsThatLeftAfterTheConfigsDropThem(t *testing.T) {
	f := &mailCertFake{}
	withMailCertFake(t, f)
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)
	installTestMailPair(t, "gone.example", []string{"mail.gone.example"}, 60)
	require.NoError(t, syncMailSNI(context.Background(), []string{"alpha.example", "gone.example"}, mailSNIServices{postfix: true, dovecot: true}))

	goneCert, goneKey := mailCertPaths(mailCerts.certDir, "gone.example")
	var sawFilesAtReload bool
	f.onCall = func(call string) {
		if strings.HasPrefix(call, "systemctl try-reload-or-restart dovecot") {
			_, err := os.Stat(goneKey)
			sawFilesAtReload = err == nil
		}
	}
	require.NoError(t, syncMailSNI(context.Background(), []string{"alpha.example"}, mailSNIServices{postfix: true, dovecot: true}))
	assert.True(t, sawFilesAtReload, "files stay until the services stop referencing them")
	for _, p := range []string{goneCert, goneKey} {
		_, err := os.Stat(p)
		assert.True(t, os.IsNotExist(err), "%s should be removed", p)
	}
	keep, _ := mailCertPaths(mailCerts.certDir, "alpha.example")
	_, err := os.Stat(keep)
	assert.NoError(t, err)
	body, err := os.ReadFile(mailCerts.sniMap)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "gone.example")
}

func TestPlanMailCertOrders(t *testing.T) {
	withMailCertFake(t, &mailCertFake{})
	installTestMailPair(t, "covered.example", []string{"mail.covered.example", "mta-sts.covered.example"}, 60)
	installTestMailPair(t, "expiring.example", []string{"mail.expiring.example"}, 5)
	installTestMailPair(t, "nosts.example", []string{"mail.nosts.example"}, 60)

	domains := []string{"covered.example", "expiring.example", "new.example", "nodns.example", "nosts.example", "failed.example"}
	mta := map[string]bool{"covered.example": true, "nosts.example": true, "new.example": true}
	kept := map[string]bool{
		"mail.covered.example": true, "mta-sts.covered.example": true,
		"mail.expiring.example": true,
		"mail.new.example":      true, "mta-sts.new.example": true,
		"mail.nosts.example":  true, // mta-sts.nosts.example does not resolve here
		"mail.failed.example": true,
	}
	mailCertFailures["failed.example"] = time.Now().Add(-time.Hour)

	jobs := planMailCertOrders(domains, mta, kept, mailCerts.certDir, 10)
	var got []string
	for _, j := range jobs {
		got = append(got, j.domain+"="+strings.Join(j.names, ","))
	}
	assert.Equal(t, []string{
		"expiring.example=mail.expiring.example",
		"new.example=mail.new.example,mta-sts.new.example",
		"failed.example=mail.failed.example",
	}, got, "renewals first, then new names, recent failures last; covered and undelegated names are skipped")

	assert.Len(t, planMailCertOrders(domains, mta, kept, mailCerts.certDir, 2), 2)
}

func TestMailCertPreflightNamesSkipCoveredDomains(t *testing.T) {
	withMailCertFake(t, &mailCertFake{})
	installTestMailPair(t, "covered.example", []string{"mail.covered.example", "mta-sts.covered.example"}, 60)
	got := mailCertPreflightNames([]string{"covered.example", "new.example"},
		map[string]bool{"covered.example": true, "new.example": true}, mailCerts.certDir)
	assert.Equal(t, []string{"mail.new.example", "mta-sts.new.example"}, got)
}

func TestIssueMailCertsInstallsPairsAndRecordsFailures(t *testing.T) {
	withMailCertFake(t, &mailCertFake{})
	jobs := []mailCertJob{
		{domain: "alpha.example", names: []string{"mail.alpha.example", "mta-sts.alpha.example"}},
		{domain: "broken.example", names: []string{"mail.broken.example"}},
	}
	issue := func(_ context.Context, names []string) ([]byte, []byte, error) {
		if names[0] == "mail.broken.example" {
			return nil, nil, errors.New("acme: unauthorized")
		}
		c, k := testCertPEM(t, names[0], names, 90*24*time.Hour, true)
		return c, k, nil
	}

	installed, err := issueMailCerts(context.Background(), jobs, mailCerts.certDir, issue)
	require.Error(t, err)
	assert.Equal(t, 1, installed)
	cert, key := mailCertPaths(mailCerts.certDir, "alpha.example")
	assert.True(t, certCoversAllSANs(cert, key, jobs[0].names, 14))
	info, err := os.Stat(key)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	_, err = os.Stat(mailSNIPendingMarker(mailCerts.certDir))
	assert.NoError(t, err, "installed pairs wait for the SNI reload")
	assert.Contains(t, mailCertFailures, "broken.example")
	assert.NotContains(t, mailCertFailures, "alpha.example")
}

func TestHostCertSANsLeaveTenantMailNamesToTheirOwnCertificates(t *testing.T) {
	cfg := &config.Config{}
	cfg.DAV.Enabled = true
	cfg.DAV.CertFile, cfg.DAV.KeyFile = hostCertPath, hostKeyPath
	cfg.DAV.ACMEHostname = "dav.example.net"
	sans, err := hostCertSANList(cfg, "node1.example.net")
	require.NoError(t, err)
	assert.Equal(t, []string{"node1.example.net", "dav.example.net"}, sans)
}

func TestHostChallengeNamesKeepEveryTenantMailName(t *testing.T) {
	got := hostChallengeNames([]string{"node1.example.net", "dav.example.net"},
		[]string{"alpha.example", "beta.example"}, map[string]bool{"alpha.example": true})
	assert.Equal(t, []string{"dav.example.net", "mail.alpha.example", "mta-sts.alpha.example", "mail.beta.example"}, got)
}

// testCertPEM returns a leaf for cn and sans valid for validity. With
// issued set, a separate CA signs it, as certCoversAllSANs expects of an
// ACME certificate.
func testCertPEM(t *testing.T, cn string, sans []string, validity time.Duration, issued bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(validity),
		DNSNames:     sans,
	}
	parent, signer := leaf, key
	if issued {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		parent = &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Test Issuing CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(365 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, signer)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestPostfixSettingsSelectMailCertificatesBySNI(t *testing.T) {
	settings := map[string]string{}
	for _, kv := range postfixSettings(true) {
		settings[kv[0]] = kv[1]
	}
	assert.Equal(t, "hash:"+mailCerts.sniMap, settings["tls_server_sni_maps"])
	assert.Equal(t, hostCertPath, settings["smtpd_tls_cert_file"], "the host certificate stays the default")
}

func TestPrepareMailSNICompilesTheMapBeforePostfixReadsIt(t *testing.T) {
	f := &mailCertFake{}
	withMailCertFake(t, f)
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)
	domains := filepath.Join(t.TempDir(), "domains")
	require.NoError(t, os.WriteFile(domains, []byte("alpha.example\tOK\n"), 0o644))

	require.NoError(t, prepareMailSNI(context.Background(), domains, mailSNIServices{postfix: true}, false))
	assert.Equal(t, 1, f.count("postmap -F hash:"+mailCerts.sniMap))
	assert.Zero(t, f.count("systemctl"), "bootstrap restarts the services itself")
	_, err := os.Stat(mailCerts.sniMap + ".db")
	require.NoError(t, err)
	_, err = os.Stat(mailCerts.dovecotSNI)
	assert.True(t, os.IsNotExist(err), "Dovecot is not managed here")
}

func TestMailSNIRetriesWithdrawals(t *testing.T) {
	for _, failure := range []string{"postmap -F", "doveconf -n", "systemctl try-reload-or-restart postfix", "systemctl try-reload-or-restart dovecot"} {
		t.Run(failure, func(t *testing.T) {
			f := &mailCertFake{}
			layout := withMailCertFake(t, f)
			services := mailSNIServices{postfix: true, dovecot: true}
			installTestMailPair(t, "gone.example", []string{"mail.gone.example"}, 60)
			cert, key := mailCertPaths(layout.certDir, "gone.example")
			require.NoError(t, syncMailSNI(t.Context(), []string{"gone.example"}, services))
			f.failOn = failure
			err := syncMailSNI(t.Context(), nil, services)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "boom")
			assert.FileExists(t, cert)
			assert.FileExists(t, key)
			assert.FileExists(t, mailSNIPendingMarker(layout.certDir))
			f.failOn, f.calls = "", nil
			require.NoError(t, syncMailSNI(t.Context(), nil, services))
			assert.Equal(t, 1, f.count("postmap -F"))
			assert.Equal(t, 1, f.count("doveconf -n"))
			assert.Equal(t, 1, f.count("systemctl try-reload-or-restart postfix"))
			assert.Equal(t, 1, f.count("systemctl try-reload-or-restart dovecot"))
			assert.NoFileExists(t, cert)
			assert.NoFileExists(t, key)
		})
	}
}

func TestMailSNIRechecksPendingDovecotConfig(t *testing.T) {
	f := &mailCertFake{}
	layout := withMailCertFake(t, f)
	services := mailSNIServices{dovecot: true}
	require.NoError(t, syncMailSNI(t.Context(), nil, services))
	require.NoError(t, markMailSNIPending(layout.certDir))
	f.doveErr, f.calls = true, nil
	require.Error(t, syncMailSNI(t.Context(), nil, services))
	assert.Zero(t, f.count("systemctl"))
	assert.FileExists(t, mailSNIPendingMarker(layout.certDir))
}

func TestMailSNIBootstrapUsesPolicyDomainsAndRejectsReadErrors(t *testing.T) {
	f := &mailCertFake{}
	layout := withMailCertFake(t, f)
	services := mailSNIServices{postfix: true}
	installTestMailPair(t, "policy.example", []string{"mail.policy.example", "mta-sts.policy.example"}, 60)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, mtaSTSManifestFile), []byte("policy.example\tenforce\n"), 0o600))
	require.NoError(t, prepareMailSNI(t.Context(), filepath.Join(dir, "domains"), services, false))
	body, err := os.ReadFile(layout.sniMap)
	require.NoError(t, err)
	assert.Contains(t, string(body), "mail.policy.example ")
	require.Error(t, prepareMailSNI(t.Context(), dir, services, false))
}

func TestMailSNIRejectsUnusableLeaf(t *testing.T) {
	for _, tc := range []struct {
		name, san string
		days      int
	}{
		{"expired", "mail.alpha.example", -1},
		{"common name only", "mail.other.example", 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layout := withMailCertFake(t, &mailCertFake{})
			cert, key := mailCertPaths(layout.certDir, "alpha.example")
			c, k := testCertPEM(t, "mail.alpha.example", []string{tc.san}, time.Duration(tc.days)*24*time.Hour, true)
			require.NoError(t, installHostCert(cert, key, c, k, func() {}))
			assert.Empty(t, installedMailCertPairs(layout.certDir, []string{"alpha.example"}))
			assert.False(t, certCoversAllSANs(cert, key, []string{"mail.alpha.example"}, 14))
		})
	}
}

func TestMailSNIRejectsWrongOrderBeforeReplacingPair(t *testing.T) {
	layout := withMailCertFake(t, &mailCertFake{})
	job := mailCertJob{domain: "alpha.example", names: []string{"mail.alpha.example", "mta-sts.alpha.example"}}
	installTestMailPair(t, job.domain, job.names, 5)
	installed, err := issueMailCerts(t.Context(), []mailCertJob{job}, layout.certDir, func(context.Context, []string) ([]byte, []byte, error) {
		c, k := testCertPEM(t, job.names[0], job.names[:1], 90*24*time.Hour, true)
		return c, k, nil
	})
	require.Error(t, err)
	assert.Zero(t, installed)
	cert, key := mailCertPaths(layout.certDir, job.domain)
	assert.True(t, certCoversAllSANs(cert, key, job.names, 0))
}

func TestMailSNIKeepsPairsUntilNginxReloads(t *testing.T) {
	f := &mailCertFake{}
	layout := withMailCertFake(t, f)
	installTestMailPair(t, "gone.example", []string{"mail.gone.example", "mta-sts.gone.example"}, 60)
	cert, key := mailCertPaths(layout.certDir, "gone.example")
	confPath := layout.mtaConf
	hosts := mtaSTSServedHosts([]mtaStsEntry{{Domain: "gone.example", Mode: "testing"}}, layout.certDir, "", "")
	require.NoError(t, os.WriteFile(confPath, []byte(renderMTASTSNginxConf(hosts, false)), 0o600))
	services := mailSNIServices{postfix: true, dovecot: true}
	require.NoError(t, syncMailSNI(t.Context(), nil, services))
	require.FileExists(t, cert)
	require.FileExists(t, key)
	changed, err := reconcileMTASTSConfAt("", confPath)
	require.NoError(t, err)
	require.True(t, changed)
	require.NoError(t, syncMailSNI(t.Context(), nil, services))
	assert.FileExists(t, cert)
	assert.FileExists(t, key)
	require.NoError(t, completeMTASTSReload(confPath))
	require.NoError(t, syncMailSNI(t.Context(), nil, services))
	assert.NoFileExists(t, cert)
	assert.NoFileExists(t, key)
}

func TestMailSNIRenewalChangesPolicyConfig(t *testing.T) {
	layout := withMailCertFake(t, &mailCertFake{})
	names := []string{"mail.alpha.example", "mta-sts.alpha.example"}
	render := func() string {
		hosts := mtaSTSServedHosts([]mtaStsEntry{{Domain: "alpha.example", Mode: "testing"}}, layout.certDir, "", "")
		require.Len(t, hosts, 1)
		return renderMTASTSNginxConf(hosts, false)
	}
	installTestMailPair(t, "alpha.example", names, 5)
	old := render()
	assert.Equal(t, old, render())
	installTestMailPair(t, "alpha.example", names, 90)
	assert.NotEqual(t, old, render())
}

func TestMailSNIRestoresSnippetOnReloadFailure(t *testing.T) {
	f := &mailCertFake{}
	layout := withMailCertFake(t, f)
	services := mailSNIServices{dovecot: true}
	require.NoError(t, syncMailSNI(t.Context(), nil, services))
	installTestMailPair(t, "alpha.example", []string{"mail.alpha.example"}, 60)
	f.failOn = "systemctl try-reload-or-restart dovecot"
	require.Error(t, syncMailSNI(t.Context(), []string{"alpha.example"}, services))
	conf, err := os.ReadFile(layout.dovecotSNI)
	require.NoError(t, err)
	assert.Equal(t, renderDovecotSNIConf(nil, false), string(conf))
}

func TestMailSNIMissingCompiledMapStopsActivation(t *testing.T) {
	f := &mailCertFake{}
	layout := withMailCertFake(t, f)
	hostCommandOutput = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	require.Error(t, syncMailSNI(t.Context(), nil, mailSNIServices{postfix: true}))
	assert.FileExists(t, mailSNIPendingMarker(layout.certDir))
}

func TestMailSNIBootstrapFinishesInterruptedPair(t *testing.T) {
	f := &mailCertFake{}
	layout := withMailCertFake(t, f)
	domains := filepath.Join(t.TempDir(), "domains")
	require.NoError(t, os.WriteFile(domains, []byte("alpha.example OK\n"), 0o600))
	cert, key := mailCertPaths(layout.certDir, "alpha.example")
	c, k := testCertPEM(t, "mail.alpha.example", []string{"mail.alpha.example"}, 90*24*time.Hour, true)
	require.NoError(t, atomicWrite(cert+".pending", c, 0o600))
	require.NoError(t, atomicWrite(key, k, 0o600))
	require.NoError(t, prepareMailSNI(t.Context(), domains, mailSNIServices{postfix: true, dovecot: true}, false))
	assert.NoFileExists(t, cert+".pending")
	assert.FileExists(t, mailSNIPendingMarker(layout.certDir))
	for _, path := range []string{layout.sniMap, layout.dovecotSNI} {
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(body), "mail.alpha.example")
	}
	assert.Zero(t, f.count("systemctl"))
}

func TestRecoverMailCertsReportsUnreadableDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.Error(t, recoverMailCerts(path))
}
