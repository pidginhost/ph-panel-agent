package listener

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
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
}

// NewReloadingCert loads the initial keypair and returns the holder. A load
// failure here is fatal to listener start (there is nothing to serve yet).
func NewReloadingCert(certFile, keyFile string) (*ReloadingCert, error) {
	r := &ReloadingCert{
		certFile:     certFile,
		keyFile:      keyFile,
		loadKeyPair:  tls.LoadX509KeyPair,
		statModTimes: statFileModTimes,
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
	}
}

// GetCertificate is the tls.Config.GetCertificate callback. It reloads when the
// files changed on disk, otherwise returns the cached certificate.
func (r *ReloadingCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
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
