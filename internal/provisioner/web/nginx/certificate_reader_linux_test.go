package nginx_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestCertificateReaderWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to test certificate reads during publication")
	}
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs", "site.example")
	cert, key := selfSignedPEM(t, "site.example")
	_, err := provisioner.InstallCertPair(certDir, cert, key)
	require.NoError(t, err)
	include, err := provisioner.CertPairConfigPath(certDir)
	require.NoError(t, err)
	certPath, err := filepath.EvalSymlinks(filepath.Join(certDir, "cert.pem"))
	require.NoError(t, err)
	require.NoError(t, os.Remove(certPath))
	// A FIFO pauses OpenSSL after opening the certificate but before the key.
	require.NoError(t, unix.Mkfifo(certPath, 0o600))
	config := fmt.Sprintf("pid %s/nginx.pid;\nerror_log stderr;\nevents {}\nhttp { access_log off; server { listen 443 ssl; include %s; } }\n", dir, include)
	configPath := filepath.Join(dir, "nginx.conf")
	require.NoError(t, os.WriteFile(configPath, []byte(config), 0o600))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nginxBin, "-t", "-q", "-e", "stderr", "-p", dir+"/", "-c", configPath) // #nosec G204 -- test binary explicitly supplied by the operator
	require.NoError(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		_ = <-done
	})
	var writer *os.File
	require.Eventually(t, func() bool {
		fd, openErr := unix.Open(certPath, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if openErr != nil {
			assert.ErrorIs(t, openErr, unix.ENXIO)
			return false
		}
		writer = os.NewFile(uintptr(fd), certPath)
		return true
	}, 5*time.Second, time.Millisecond)
	t.Cleanup(func() {
		if writer != nil {
			assert.NoError(t, writer.Close())
		}
	})

	for i := 0; i < 3; i++ {
		nextCert, nextKey := selfSignedPEM(t, "site.example")
		_, err = provisioner.InstallCertPair(certDir, nextCert, nextKey)
		require.NoError(t, err)
	}
	_, err = writer.Write(cert)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	writer = nil
	select {
	case err := <-done:
		done <- err
		require.NoError(t, err, "nginx must load the key from the generation whose certificate it opened")
	case <-ctx.Done():
		t.Fatal("nginx did not finish reading the pinned pair")
	}
}
