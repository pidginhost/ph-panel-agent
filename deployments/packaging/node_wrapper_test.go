package packaging

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nodeWrapperPath = "/usr/lib/phpanel/node-socket-wrapper.js"

// The builtin node runtime preloads the wrapper from nodeWrapperPath, so every
// package must install it there.
func TestPackagesShipNodeSocketWrapper(t *testing.T) {
	_, err := os.Stat("node-socket-wrapper.js")
	require.NoError(t, err)
	for _, file := range []string{"../../internal/provisioner/runtime/builtin/node.yaml", "../../configs/runtimes/node.yaml"} {
		def, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Contains(t, string(def), `"`+nodeWrapperPath+`"`, file)
	}

	makefile, err := os.ReadFile("../../Makefile")
	require.NoError(t, err)
	assert.Contains(t, string(makefile), "deployments/packaging/node-socket-wrapper.js $$PKGDIR"+nodeWrapperPath)

	ci, err := os.ReadFile("../../.gitlab-ci.yml")
	require.NoError(t, err)
	assert.Contains(t, string(ci), `deployments/packaging/node-socket-wrapper.js "${PKGDIR}`+nodeWrapperPath+`"`, "deb job")
	assert.Contains(t, string(ci), `cp deployments/packaging/node-socket-wrapper.js "$TOP/SOURCES/"`, "rpm job")

	spec, err := os.ReadFile("rpm/phpanel-agent.spec")
	require.NoError(t, err)
	install, files, ok := splitRPMSections(string(spec))
	require.True(t, ok)
	assert.Contains(t, install, "%{_sourcedir}/node-socket-wrapper.js %{buildroot}"+nodeWrapperPath)
	assert.Contains(t, strings.Fields(files), nodeWrapperPath)
}

// The wrapper makes an application's own listen() serve the descriptor the
// agent passes, whatever the application asks to listen on.
func TestNodeSocketWrapperServesTheInheritedListener(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	wrapper, err := filepath.Abs("node-socket-wrapper.js")
	require.NoError(t, err)
	dir, err := os.MkdirTemp("/tmp", "phpanel-node-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	app := filepath.Join(dir, "app.js")
	require.NoError(t, os.WriteFile(app, []byte(
		"require('http').createServer((req, res) => res.end('from app')).listen(8080, () => console.log('ready'));\n"), 0o600))

	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	listener, err := ln.(*net.UnixListener).File()
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	cmd := exec.Command(node, "--require", wrapper, app) // #nosec G204 -- test runs the repository's wrapper with a fixture app
	cmd.Env = []string{"PHPANEL_LISTEN_FD=3"}
	cmd.ExtraFiles = []*os.File{listener}
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "ready\n", line, "the listen callback still runs")

	for request, want := range map[string]string{
		"PHPANEL-PROBE\r\n\r\n":                                  "HTTP/1.1 400",
		"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n": "from app",
	} {
		conn, err := net.Dial("unix", path)
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = conn.Write([]byte(request))
		require.NoError(t, err)
		reply, _ := readAll(conn)
		require.NoError(t, conn.Close())
		assert.Contains(t, reply, want)
	}
}

func readAll(conn net.Conn) (string, error) {
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String(), err
		}
	}
}
