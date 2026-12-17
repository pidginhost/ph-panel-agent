package listener

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const reloadAttempts = 2

var errCertificateChangedDuringLoad = errors.New("TLS certificate files changed while loading")

type keyPairLoader func(certFile, keyFile string) (tls.Certificate, error)

type modTimeReader func(certFile, keyFile string) (time.Time, time.Time, error)

// ReloadingCert serves a TLS keypair from disk and hot-reloads it when either
// file's modtime advances, so a host-cert renewal (the renewer rewrites
// host.crt/host.key in place) is picked up without restarting the DAV
// listener. A mid-rewrite read that yields a mismatched pair is tolerated: the
// previously cached certificate keeps being served until a consistent reload
// succeeds.
type ReloadingCert struct {
	certFile, keyFile string
	loadKeyPair       keyPairLoader
	statModTimes      modTimeReader

	mu      sync.RWMutex
	cached  *tls.Certificate
	certMod time.Time
	keyMod  time.Time

	// mailDir holds the agent's per-domain mail pairs, <domain>.crt and
	// <domain>.key, beside the default pair. A client that asks for
	// mail.<domain> gets that domain's pair when one exists.
	mailDir string
	mailMu  sync.Mutex
	mail    map[string]*ReloadingCert
}

// NewReloadingCert loads the initial keypair and returns the holder. A load
// failure here is fatal to listener start (there is nothing to serve yet).
func NewReloadingCert(certFile, keyFile string) (*ReloadingCert, error) {
	r := &ReloadingCert{
		certFile:     certFile,
		keyFile:      keyFile,
		loadKeyPair:  tls.LoadX509KeyPair,
		statModTimes: statFileModTimes,
		mailDir:      filepath.Join(filepath.Dir(certFile), "mail"),
	}
	if _, err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// NewPendingReloadingCert returns a holder for a keypair that does not exist
// yet, such as the host certificate the agent issues after its first start.
// Handshakes fail until both files load; the first successful load is then
// cached and hot-reloaded like any other.
func NewPendingReloadingCert(certFile, keyFile string) *ReloadingCert {
	return &ReloadingCert{
		certFile:     certFile,
		keyFile:      keyFile,
		loadKeyPair:  tls.LoadX509KeyPair,
		statModTimes: statFileModTimes,
		mailDir:      filepath.Join(filepath.Dir(certFile), "mail"),
	}
}

// GetCertificate is the tls.Config.GetCertificate callback. It reloads when the
// files changed on disk, otherwise returns the cached certificate.
func (r *ReloadingCert) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := r.mailCertificate(hello); c != nil {
		return c, nil
	}
	if r.stale() {
		return r.reload()
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cached, nil
}

func (r *ReloadingCert) stale() bool {
	r.mu.RLock()
	empty := r.cached == nil
	r.mu.RUnlock()
	if empty {
		// Nothing to serve: reload, so a missing file reports its error.
		return true
	}
	cm, km, err := r.modTimes()
	if err != nil {
		// Cannot stat (transient) -- keep serving the cached cert.
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return !cm.Equal(r.certMod) || !km.Equal(r.keyMod)
}

func (r *ReloadingCert) modTimes() (cert, key time.Time, err error) {
	reader := r.statModTimes
	if reader == nil {
		reader = statFileModTimes
	}
	return reader(r.certFile, r.keyFile)
}

func statFileModTimes(certFile, keyFile string) (cert, key time.Time, err error) {
	ci, err := os.Stat(certFile)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	ki, err := os.Stat(keyFile)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return ci.ModTime(), ki.ModTime(), nil
}

func (r *ReloadingCert) reload() (*tls.Certificate, error) {
	loader := r.loadKeyPair
	if loader == nil {
		loader = tls.LoadX509KeyPair
	}

	var lastErr error
	for attempt := 0; attempt < reloadAttempts; attempt++ {
		beforeCertMod, beforeKeyMod, err := r.modTimes()
		if err != nil {
			return r.cachedOrError(fmt.Errorf("stat TLS certificate files: %w", err))
		}

		cert, err := loader(r.certFile, r.keyFile)
		if err != nil {
			// A mismatched cert/key seen mid-rewrite is transient; keep serving
			// the last good pair if we have one.
			return r.cachedOrError(fmt.Errorf("load TLS certificate: %w", err))
		}

		afterCertMod, afterKeyMod, err := r.modTimes()
		if err != nil {
			return r.cachedOrError(fmt.Errorf("stat TLS certificate files: %w", err))
		}
		if !beforeCertMod.Equal(afterCertMod) || !beforeKeyMod.Equal(afterKeyMod) {
			lastErr = errCertificateChangedDuringLoad
			continue
		}

		r.mu.Lock()
		r.cached = &cert
		r.certMod, r.keyMod = afterCertMod, afterKeyMod
		cached := r.cached
		r.mu.Unlock()
		return cached, nil
	}

	return r.cachedOrError(lastErr)
}

func (r *ReloadingCert) cachedOrError(err error) (*tls.Certificate, error) {
	r.mu.RLock()
	cached := r.cached
	r.mu.RUnlock()
	if cached != nil {
		return cached, nil
	}
	if err == nil {
		err = errors.New("load TLS certificate")
	}
	return nil, err
}

// mailCertificate returns the pair for a mail.<domain> server name, or nil
// to use the default. Holders exist only for pairs present on disk, so
// client-chosen names cannot grow the map.
func (r *ReloadingCert) mailCertificate(hello *tls.ClientHelloInfo) *tls.Certificate {
	if r.mailDir == "" || hello == nil {
		return nil
	}
	domain, ok := mailServerDomain(hello.ServerName)
	if !ok {
		return nil
	}
	certFile := filepath.Join(r.mailDir, domain+".crt")
	keyFile := filepath.Join(r.mailDir, domain+".key")
	if !regularMailFile(certFile) || !regularMailFile(keyFile) {
		r.mailMu.Lock()
		delete(r.mail, domain)
		r.mailMu.Unlock()
		return nil
	}
	r.mailMu.Lock()
	holder := r.mail[domain]
	if holder == nil {
		holder = &ReloadingCert{
			certFile:     certFile,
			keyFile:      keyFile,
			loadKeyPair:  r.loadKeyPair,
			statModTimes: r.statModTimes,
		}
		if r.mail == nil {
			r.mail = make(map[string]*ReloadingCert)
		}
		r.mail[domain] = holder
	}
	r.mailMu.Unlock()
	c, err := holder.GetCertificate(nil)
	if err != nil {
		return nil
	}
	leaf := c.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return nil
		}
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname("mail."+domain) != nil {
		return nil
	}
	return c
}

func regularMailFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// mailServerDomain returns <domain> for a mail.<domain> server name made of
// DNS labels only, since the domain becomes a file name.
func mailServerDomain(serverName string) (string, bool) {
	name := strings.TrimSuffix(strings.ToLower(serverName), ".")
	domain, ok := strings.CutPrefix(name, "mail.")
	if !ok || len(name) > 253 || !strings.Contains(domain, ".") {
		return "", false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	return domain, true
}
