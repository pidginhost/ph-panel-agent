package provisioner_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestResolveDocumentRoot(t *testing.T) {
	tests := []struct {
		name string
		root string
		want string
	}{
		{name: "empty defaults to public_html", root: "", want: "/home/alice/public_html"},
		{name: "relative", root: "sites/main", want: "/home/alice/sites/main"},
		{name: "relative with surrounding space", root: "  public_html  ", want: "/home/alice/public_html"},
		{name: "relative dot prefix", root: "./public_html/", want: "/home/alice/public_html"},
		{name: "absolute under home", root: "/home/alice/public_html", want: "/home/alice/public_html"},
		{name: "absolute nested under home", root: "/home/alice/public_html/blog", want: "/home/alice/public_html/blog"},
		{name: "cpanel style addon root", root: "blog.example.com", want: "/home/alice/blog.example.com"},
		{name: "cpanel imported addon root", root: "/home/alice/blog.example.com", want: "/home/alice/blog.example.com"},
		{name: "app installer subdirectory", root: "public_html/apps/wordpress", want: "/home/alice/public_html/apps/wordpress"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := provisioner.ResolveDocumentRoot("/home/alice", tt.root)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveDocumentRootRejectsUnsafeHome(t *testing.T) {
	for _, home := range []string{"/home/ali ce", "/home/alice;", "/home/$user", "/home/alice\nroot=/etc", "/home/alice\x00"} {
		for _, root := range []string{"", "public_html"} {
			t.Run(home+"/"+root, func(t *testing.T) {
				got, err := provisioner.ResolveDocumentRoot(home, root)
				require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
				assert.Empty(t, got)
			})
		}
	}
}

func TestResolveDocumentRootRejectsUnsafeRoots(t *testing.T) {
	tests := []struct {
		name string
		home string
		root string
	}{
		{name: "absolute outside home", home: "/home/alice", root: "/srv/custom"},
		{name: "absolute system dir", home: "/home/alice", root: "/etc"},
		{name: "sibling home sharing a prefix", home: "/home/alice", root: "/home/alicex/public_html"},
		{name: "home itself absolute", home: "/home/alice", root: "/home/alice"},
		{name: "home itself with slash", home: "/home/alice", root: "/home/alice/"},
		{name: "home itself relative", home: "/home/alice", root: "."},
		{name: "relative traversal", home: "/home/alice", root: "../bob/public_html"},
		{name: "traversal after a real dir", home: "/home/alice", root: "public_html/../../bob"},
		{name: "traversal that stays inside", home: "/home/alice", root: "public_html/../public_html"},
		{name: "absolute traversal", home: "/home/alice", root: "/home/alice/../bob/public_html"},
		{name: "trailing traversal", home: "/home/alice", root: "/home/alice/public_html/.."},
		{name: "semicolon", home: "/home/alice", root: "public_html;"},
		{name: "open brace", home: "/home/alice", root: "public_html{"},
		{name: "close brace", home: "/home/alice", root: "public_html}"},
		{name: "single quote", home: "/home/alice", root: "pub'lic"},
		{name: "double quote", home: "/home/alice", root: `pub"lic`},
		{name: "comment", home: "/home/alice", root: "pub#lic"},
		{name: "variable", home: "/home/alice", root: "pub$lic"},
		{name: "backslash", home: "/home/alice", root: `pub\lic`},
		{name: "inner space", home: "/home/alice", root: "public html"},
		{name: "tab", home: "/home/alice", root: "public\thtml"},
		{name: "no-break space", home: "/home/alice", root: "public\u00a0html"},
		{name: "newline directive injection", home: "/home/alice", root: "public_html;\n}\nserver {\n    root /etc"},
		{name: "carriage return", home: "/home/alice", root: "public_html\rx"},
		{name: "nul byte", home: "/home/alice", root: "public_html\x00/etc"},
		{name: "delete control", home: "/home/alice", root: "public_html\x7f"},
		{name: "empty home", home: "", root: "public_html"},
		{name: "relative home", home: "home/alice", root: "public_html"},
		{name: "filesystem root as home", home: "/", root: "etc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := provisioner.ResolveDocumentRoot(tt.home, tt.root)
			require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
			assert.Empty(t, got)
		})
	}
}

func TestPHPFPMLogPathStaysInTenantHome(t *testing.T) {
	assert.Equal(t, "/home/alice/logs/php-fpm.log", provisioner.PHPFPMLogPath("/home/alice"))
}
