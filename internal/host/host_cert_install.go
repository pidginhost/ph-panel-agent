package host

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Keep the public chain until both files are durable and the mail reloads
// have run. The private key stays at its normal path.
func installHostCert(certPath, keyPath string, cert, key []byte, reload func()) error {
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		return errors.New("issued host certificate and key do not match")
	}
	if err := atomicWrite(certPath+".pending", cert, 0o600); err != nil {
		return fmt.Errorf("stage host certificate: %w", err)
	}
	if err := atomicWrite(keyPath, key, 0o600); err != nil {
		return fmt.Errorf("install host key: %w", err)
	}
	return finishHostCert(certPath, cert, reload)
}

func recoverHostCert(certPath, keyPath string, reload func()) error {
	pending := certPath + ".pending"
	cert, err := os.ReadFile(pending) // #nosec G304 -- staged public chain beside the managed host certificate
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pending host certificate: %w", err)
	}
	key, err := os.ReadFile(keyPath) // #nosec G304 -- managed host private key
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read host key: %w", err)
	}
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		// Stopped before publishing the matching key. The normal issuance
		// path can retry with the currently installed pair.
		return clearPendingHostCert(certPath)
	}
	// A failed sync may have left the key visible but not durable.
	if err := syncDir(filepath.Dir(keyPath)); err != nil {
		return err
	}
	return finishHostCert(certPath, cert, reload)
}

func finishHostCert(certPath string, cert []byte, reload func()) error {
	if err := atomicWrite(certPath, cert, 0o644); err != nil {
		return fmt.Errorf("install host certificate: %w", err)
	}
	reload()
	return clearPendingHostCert(certPath)
}

func clearPendingHostCert(certPath string) error {
	if err := os.Remove(certPath + ".pending"); err != nil {
		return fmt.Errorf("clear pending host certificate: %w", err)
	}
	return syncDir(filepath.Dir(certPath))
}
