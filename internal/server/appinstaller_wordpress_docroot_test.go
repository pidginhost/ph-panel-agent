package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// TestInstallWordPressRejectsAbsoluteDocrootOutsideHome closes the one
// installer RPC that confined relative document roots but passed absolute
// ones through. The outside directory already holds a wp-config.php, so a
// missing check shows up as a reported install instead of a rejection.
func TestInstallWordPressRejectsAbsoluteDocrootOutsideHome(t *testing.T) {
	homeBase := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, "alice"), 0o755))
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.MkdirAll(outside, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "wp-config.php"), []byte("<?php"), 0o644))

	store := seedDesiredState(t, "t-wp-escape", "alice")
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.InstallWordPress(context.Background(), &agentv1.InstallWordPressRequest{
		TenantId:      "t-wp-escape",
		Domain:        "example.com",
		DocumentRoot:  outside,
		DbName:        "wp",
		DbUser:        "wp",
		AdminUser:     "admin",
		AdminEmail:    "admin@example.com",
		AdminPassword: "secret-pass",
	})

	require.Error(t, err, "response: %v", resp)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "escapes tenant home")
}

func TestInstallWordPressDocumentRootMatchesVHost(t *testing.T) {
	for _, tt := range []struct {
		name    string
		root    string
		want    string
		wantErr bool
	}{
		{name: "default", want: "public_html"},
		{name: "relative", root: "sites/blog", want: "sites/blog"},
		{name: "absolute", root: "$HOME/public_html", want: "public_html"},
		{name: "app installer", root: "public_html/apps/wordpress", want: "public_html/apps/wordpress"},
		{name: "cpanel import", root: "$HOME/blog.example.com", want: "blog.example.com"},
		{name: "trimmed root", root: "  public_html  ", want: "public_html"},
		{name: "absolute home", root: "$HOME", wantErr: true},
		{name: "relative home", root: ".", wantErr: true},
		{name: "traversal inside home", root: "site/../public_html", wantErr: true},
		{name: "syntax", root: "site;", wantErr: true},
		{name: "whitespace", root: "public html", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			homeBase := t.TempDir()
			home := filepath.Join(homeBase, "alice")
			root := strings.ReplaceAll(tt.root, "$HOME", home)
			dir := filepath.Join(home, tt.want)
			if tt.wantErr {
				dir = root
				if !filepath.IsAbs(dir) {
					dir = filepath.Join(home, dir)
				}
			}
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "wp-config.php"), []byte("<?php"), 0o644))
			store := seedDesiredState(t, "t-wp-root", "alice")
			svc := newAppInstallerService(store, nil, homeBase)

			resp, err := svc.InstallWordPress(context.Background(), &agentv1.InstallWordPressRequest{
				TenantId: "t-wp-root", Domain: "example.com", DocumentRoot: root,
				DbName: "wp", DbUser: "wp", AdminUser: "admin",
				AdminEmail: "admin@example.com", AdminPassword: "secret-pass",
			})

			if tt.wantErr {
				require.Equal(t, codes.InvalidArgument, status.Code(err), "response: %v", resp)
				assert.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.True(t, resp.Success, resp.Message)
			assert.True(t, resp.AlreadyInstalled, resp.Message)
			assert.Contains(t, resp.Message, filepath.Join(dir, "wp-config.php"))
		})
	}
}
