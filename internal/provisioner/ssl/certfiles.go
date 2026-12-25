package ssl

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// certDomainDir resolves a domain-owned certificate directory without allowing
// a malformed desired-state value to escape certDir.
func certDomainDir(certDir, domain string) (string, error) {
	if domain == "" || strings.TrimSpace(domain) != domain || domain == "." || domain == ".." ||
		filepath.Base(domain) != domain || strings.IndexFunc(domain, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("invalid certificate domain %q", domain)
	}

	dir := filepath.Join(certDir, domain)
	rel, err := filepath.Rel(certDir, dir)
	if err != nil {
		return "", fmt.Errorf("resolve certificate domain %q: %w", domain, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid certificate domain %q", domain)
	}
	return dir, nil
}

// removeUnusedCert deletes the certificate directory of a name the account no
// longer has and reports whether it did. The web stage withdrew the account's
// own vhost earlier in the pass, so a vhost with that name belongs to the
// account that took the domain over: without its certificate nginx -t fails
// for the whole node. The caller holds the nginx config lock.
func removeUnusedCert(certDir, configDir, domain string) (bool, error) {
	dir, err := certDomainDir(certDir, domain)
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(filepath.Join(configDir, domain+".conf")); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("inspect vhost: %w", err)
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect certs: %w", err)
	}
	return true, os.RemoveAll(dir)
}

// Go ignores PEM headers and skips malformed blocks that OpenSSL can reject.
// Refuse them before publication, since nginx validates every vhost together.
func verifyCustomCertificate(names []string, cert, key []byte) error {
	var leaf *x509.Certificate
	blocks := 0
	for rest := cert; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		blocks++
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("PEM block %d is not a certificate", blocks)
		}
		if len(block.Headers) > 0 {
			return fmt.Errorf("certificate %d has unsupported PEM headers", blocks)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			// X.509 diagnostics can quote arbitrary certificate fields.
			return fmt.Errorf("parse certificate %d: invalid X.509 data", blocks)
		}
		if leaf == nil {
			leaf = parsed
		}
	}
	if leaf == nil {
		return errors.New("no certificate PEM block")
	}
	if bytes.Count(cert, []byte("-----BEGIN")) != blocks {
		return errors.New("malformed PEM block in certificate chain")
	}
	if err := verifyCustomPrivateKey(key); err != nil {
		return err
	}
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		// TLS parser errors can quote labels from the submitted key.
		return errors.New("key does not match the certificate or has an unsupported type")
	}
	for _, domain := range names {
		if err := leaf.VerifyHostname(domain); err != nil {
			return fmt.Errorf("certificate does not cover %s", domain)
		}
	}
	return nil
}

// X509KeyPair does not require the PEM label to match the key encoding.
// nginx uses OpenSSL, which selects a decoder from the label instead.
func verifyCustomPrivateKey(key []byte) error {
	var first *pem.Block
	blocks := 0
	for rest := key; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		blocks++
		if len(block.Headers) > 0 {
			return errors.New("private key has unsupported PEM headers")
		}
		if first == nil && (block.Type == "PRIVATE KEY" || strings.HasSuffix(block.Type, " PRIVATE KEY")) {
			first = block
		}
	}
	if bytes.Count(key, []byte("-----BEGIN")) != blocks {
		return errors.New("malformed PEM block in private key")
	}
	if first == nil {
		return errors.New("no private key PEM block")
	}
	var err error
	switch first.Type {
	case "RSA PRIVATE KEY":
		_, err = x509.ParsePKCS1PrivateKey(first.Bytes)
	case "EC PRIVATE KEY":
		_, err = x509.ParseECPrivateKey(first.Bytes)
	case "PRIVATE KEY":
		_, err = x509.ParsePKCS8PrivateKey(first.Bytes)
	default:
		return errors.New("unsupported private key PEM type")
	}
	if err != nil {
		// Parser diagnostics must not expose submitted key content.
		return errors.New("invalid private key encoding for PEM type")
	}
	return nil
}

// The config lock excludes agent validation while the certificate lock excludes
// other writers. A published pair needs activation even if syncing its directory
// fails; the next pass must retain that pending reload.
func installCert(change *nginx.ConfigChange, certDir, domain string, cert, key []byte) (bool, error) {
	domainDir, err := certDomainDir(certDir, domain)
	if err != nil {
		return false, err
	}
	swap, err := provisioner.InstallCertPair(domainDir, cert, key)
	if swap == nil {
		return false, err
	}
	change.Record(swap.Undo, swap.Redo)
	return true, err
}
