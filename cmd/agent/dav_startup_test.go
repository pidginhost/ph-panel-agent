package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestStartDAVListenerCertificateErrors(t *testing.T) {
	key, err := identity.GenerateKey()
	require.NoError(t, err)
	cert, err := identity.GenerateSelfSignedCert(key, time.Hour)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	otherKey, err := identity.GenerateKey()
	require.NoError(t, err)
	otherKeyDER, err := x509.MarshalPKCS8PrivateKey(otherKey)
	require.NoError(t, err)
	otherKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherKeyDER})

	for _, tc := range []struct {
		name      string
		cert      []byte
		key       []byte
		certIsDir bool
		noSecret  bool
		wantErr   string
	}{
		{name: "valid certificate", cert: certPEM, key: keyPEM},
		{name: "both files missing"},
		{name: "certificate missing", key: keyPEM},
		{name: "key missing", cert: certPEM},
		{name: "malformed certificate", cert: []byte("invalid PEM"), key: keyPEM, wantErr: "load DAV TLS certificate"},
		{name: "malformed key", cert: certPEM, key: []byte("invalid PEM"), wantErr: "load DAV TLS certificate"},
		{name: "mismatched pair", cert: certPEM, key: otherKeyPEM, wantErr: "load DAV TLS certificate"},
		{name: "certificate is a directory", certIsDir: true, key: keyPEM, wantErr: "load DAV TLS certificate"},
		{name: "missing cache secret still fails", noSecret: true, wantErr: "read DAV credential-cache secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{
				CertsDir: dir,
				DAV: config.DAVConfig{
					Enabled:  true,
					Listen:   "127.0.0.1:0",
					CertFile: filepath.Join(dir, "host.crt"),
					KeyFile:  filepath.Join(dir, "host.key"),
				},
			}
			if tc.certIsDir {
				require.NoError(t, os.Mkdir(cfg.DAV.CertFile, 0o700))
			} else if tc.cert != nil {
				require.NoError(t, os.WriteFile(cfg.DAV.CertFile, tc.cert, 0o600))
			}
			if tc.key != nil {
				require.NoError(t, os.WriteFile(cfg.DAV.KeyFile, tc.key, 0o600))
			}
			if !tc.noSecret {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "agent-key.pem"), keyPEM, 0o600))
			}
			st, err := state.Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, st.Close()) })
			ctx, cancel := context.WithCancel(t.Context())
			workers := &agentWorkers{ctx: ctx, cancel: cancel, stopSnapshotter: func() {}}
			t.Cleanup(workers.Stop)

			err = startDAVListener(workers, cfg, st, nil, nil, backend.New(), nil)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
