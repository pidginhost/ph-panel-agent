package solver_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// The agent writes HTTP-01 tokens as root into a tenant's document root,
// which the tenant controls: it can replace the docroot, .well-known,
// acme-challenge, or a token file with a symbolic link at any time. None of
// that may make root create, overwrite, or delete anything outside the
// challenge directory.

const (
	testDomain = "example.com"
	testToken  = "tok_en-1"
	testAuth   = "tok_en-1.thumbprint"
)

// challengeLayout builds parent/{home,outside} with a real public_html in
// home, and a solver for testDomain anchored at the home.
func challengeLayout(t *testing.T) (s *solver.HTTP01, home, docroot, outside string) {
	t.Helper()
	parent := t.TempDir()
	home = filepath.Join(parent, "home")
	outside = filepath.Join(parent, "outside")
	docroot = filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0o755))
	require.NoError(t, os.Mkdir(outside, 0o755))
	s = solver.NewHTTP01(map[string]solver.Webroot{testDomain: {Base: home, Dir: docroot}})
	return s, home, docroot, outside
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be created in %s", dir)
}

func TestHTTP01PresentRefusesSymlinkedComponents(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, home, docroot, outside string)
	}{
		{name: "docroot", plant: func(t *testing.T, _, docroot, outside string) {
			require.NoError(t, os.Remove(docroot))
			require.NoError(t, os.Symlink(outside, docroot))
		}},
		{name: "docroot relative link", plant: func(t *testing.T, _, docroot, outside string) {
			require.NoError(t, os.Remove(docroot))
			require.NoError(t, os.Symlink(filepath.Join("..", filepath.Base(outside)), docroot))
		}},
		{name: "well-known", plant: func(t *testing.T, _, docroot, outside string) {
			require.NoError(t, os.Symlink(outside, filepath.Join(docroot, ".well-known")))
		}},
		{name: "acme-challenge", plant: func(t *testing.T, _, docroot, outside string) {
			require.NoError(t, os.Mkdir(filepath.Join(docroot, ".well-known"), 0o755))
			require.NoError(t, os.Symlink(outside, filepath.Join(docroot, ".well-known", "acme-challenge")))
		}},
		{name: "dangling acme-challenge", plant: func(t *testing.T, _, docroot, outside string) {
			require.NoError(t, os.Mkdir(filepath.Join(docroot, ".well-known"), 0o755))
			require.NoError(t, os.Symlink(filepath.Join(outside, "made"), filepath.Join(docroot, ".well-known", "acme-challenge")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, home, docroot, outside := challengeLayout(t)
			tc.plant(t, home, docroot, outside)

			err := s.Present(context.Background(), testDomain, testToken, testAuth)
			require.ErrorIs(t, err, tenantfs.ErrSymlink)
			assertEmptyDir(t, outside)
		})
	}
}

// A token file the tenant pre-planted as a link is replaced, not written
// through: its target keeps its contents, and a dangling target is not
// created.
func TestHTTP01PresentReplacesPlantedTokenLink(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
	}{
		{name: "existing target", target: "passwd"},
		{name: "dangling target", target: "cron-job"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, docroot, outside := challengeLayout(t)
			require.NoError(t, os.WriteFile(filepath.Join(outside, "passwd"), []byte("keep"), 0o644))
			challengeDir := filepath.Join(docroot, ".well-known", "acme-challenge")
			require.NoError(t, os.MkdirAll(challengeDir, 0o755))
			require.NoError(t, os.Symlink(filepath.Join(outside, tc.target), filepath.Join(challengeDir, testToken)))

			require.NoError(t, s.Present(context.Background(), testDomain, testToken, testAuth))

			info, err := os.Lstat(filepath.Join(challengeDir, testToken))
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular(), "the planted link is replaced by the token file")
			assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
			body, err := os.ReadFile(filepath.Join(challengeDir, testToken))
			require.NoError(t, err)
			assert.Equal(t, testAuth, string(body))

			kept, err := os.ReadFile(filepath.Join(outside, "passwd"))
			require.NoError(t, err)
			assert.Equal(t, "keep", string(kept))
			_, err = os.Lstat(filepath.Join(outside, "cron-job"))
			assert.True(t, os.IsNotExist(err), "a dangling link target must not be created")
		})
	}
}

// The tenant can swap the challenge path for a link after Present. CleanUp
// must not follow it and delete a same-named file elsewhere.
func TestHTTP01CleanUpDoesNotFollowSwappedLink(t *testing.T) {
	s, _, docroot, outside := challengeLayout(t)
	require.NoError(t, s.Present(context.Background(), testDomain, testToken, testAuth))

	wellKnown := filepath.Join(docroot, ".well-known")
	require.NoError(t, os.Rename(wellKnown, filepath.Join(docroot, "moved")))
	victim := filepath.Join(outside, "acme-challenge", testToken)
	require.NoError(t, os.MkdirAll(filepath.Dir(victim), 0o755))
	require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o644))
	require.NoError(t, os.Symlink(outside, wellKnown))

	err := s.CleanUp(context.Background(), testDomain, testToken, testAuth)
	require.ErrorIs(t, err, tenantfs.ErrSymlink)
	body, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "keep", string(body))
}

func TestHTTP01CleanUpRejectsInvalidToken(t *testing.T) {
	s, _, docroot, _ := challengeLayout(t)
	secret := filepath.Join(docroot, ".well-known", "secret")
	require.NoError(t, os.MkdirAll(filepath.Dir(secret), 0o755))
	require.NoError(t, os.WriteFile(secret, []byte("keep"), 0o644))

	err := s.CleanUp(context.Background(), testDomain, "../secret", testAuth)
	require.ErrorContains(t, err, "invalid ACME challenge token")
	_, err = os.Stat(secret)
	assert.NoError(t, err)
}

func TestHTTP01CleanUpToleratesMissingChallenge(t *testing.T) {
	for _, missing := range []string{
		".",
		"public_html",
		"public_html/.well-known",
		"public_html/.well-known/acme-challenge",
		"public_html/.well-known/acme-challenge/" + testToken,
	} {
		t.Run(missing, func(t *testing.T) {
			s, home, _, outside := challengeLayout(t)
			require.NoError(t, s.Present(context.Background(), testDomain, testToken, testAuth))
			missingPath := filepath.Join(home, missing)
			require.NoError(t, os.RemoveAll(missingPath))

			require.NoError(t, s.CleanUp(context.Background(), testDomain, testToken, testAuth))
			require.NoError(t, s.CleanUp(context.Background(), testDomain, testToken, testAuth), "cleanup is idempotent")
			require.NoError(t, s.CleanUp(context.Background(), "unknown.example", testToken, testAuth))
			_, err := os.Lstat(missingPath)
			assert.ErrorIs(t, err, os.ErrNotExist, "cleanup must not recreate missing directories")
			assertEmptyDir(t, outside)
		})
	}
}

func TestHTTP01CleanUpReportsInvalidBase(t *testing.T) {
	for _, kind := range []string{"file", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			s, home, _, _ := challengeLayout(t)
			require.NoError(t, os.RemoveAll(home))
			if kind == "fifo" {
				require.NoError(t, syscall.Mkfifo(home, 0o600))
			} else {
				require.NoError(t, os.WriteFile(home, []byte("keep"), 0o600))
			}

			done := make(chan error, 1)
			go func() { done <- s.CleanUp(context.Background(), testDomain, testToken, testAuth) }()
			select {
			case err := <-done:
				require.ErrorIs(t, err, syscall.ENOTDIR)
			case <-time.After(5 * time.Second):
				t.Fatal("CleanUp blocked on a non-directory base")
			}
			_, err := os.Lstat(home)
			require.NoError(t, err, "cleanup must preserve an invalid base")
		})
	}
}

func TestHTTP01PresentRefusesDocrootOutsideBase(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	outside := filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(home, 0o755))
	require.NoError(t, os.Mkdir(outside, 0o755))
	s := solver.NewHTTP01(map[string]solver.Webroot{testDomain: {Base: home, Dir: outside}})

	require.Error(t, s.Present(context.Background(), testDomain, testToken, testAuth))
	assertEmptyDir(t, outside)
}

// A missing docroot is created below the anchor, as before, so issuance does
// not depend on the tenant having uploaded anything yet.
func TestHTTP01PresentCreatesMissingDocroot(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	require.NoError(t, os.Mkdir(home, 0o755))
	docroot := filepath.Join(home, "sites", "shop")
	s := solver.NewHTTP01(map[string]solver.Webroot{testDomain: {Base: home, Dir: docroot}})

	require.NoError(t, s.Present(context.Background(), testDomain, testToken, testAuth))
	body, err := os.ReadFile(filepath.Join(docroot, ".well-known", "acme-challenge", testToken))
	require.NoError(t, err)
	assert.Equal(t, testAuth, string(body))

	require.NoError(t, s.CleanUp(context.Background(), testDomain, testToken, testAuth))
	_, err = os.Lstat(filepath.Join(docroot, ".well-known", "acme-challenge", testToken))
	assert.True(t, os.IsNotExist(err))
}

// A FIFO where .well-known belongs must fail Present at once, and a FIFO at
// the token name is replaced without being opened: neither may stall the
// agent's issuance.
func TestHTTP01PresentDoesNotBlockOnFIFO(t *testing.T) {
	for _, tc := range []struct {
		name    string
		plant   func(t *testing.T, docroot string)
		wantErr bool
	}{
		{name: "well-known", wantErr: true, plant: func(t *testing.T, docroot string) {
			require.NoError(t, syscall.Mkfifo(filepath.Join(docroot, ".well-known"), 0o600))
		}},
		{name: "token", plant: func(t *testing.T, docroot string) {
			require.NoError(t, os.MkdirAll(filepath.Join(docroot, ".well-known", "acme-challenge"), 0o755))
			require.NoError(t, syscall.Mkfifo(filepath.Join(docroot, ".well-known", "acme-challenge", testToken), 0o600))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, docroot, _ := challengeLayout(t)
			tc.plant(t, docroot)
			done := make(chan error, 1)
			go func() { done <- s.Present(context.Background(), testDomain, testToken, testAuth) }()
			select {
			case err := <-done:
				if tc.wantErr {
					require.ErrorContains(t, err, "not a directory")
					return
				}
				require.NoError(t, err)
				body, err := os.ReadFile(filepath.Join(docroot, ".well-known", "acme-challenge", testToken))
				require.NoError(t, err)
				assert.Equal(t, testAuth, string(body))
			case <-time.After(5 * time.Second):
				t.Fatal("Present blocked on a FIFO")
			}
		})
	}
}

// TenantWebroot is the one place a tenant domain's webroot is built: the
// document root is resolved by the same rules as the nginx root directive
// and anchored at the tenant home.
func TestTenantWebrootResolvesAndAnchorsAtHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for docroot, want := range map[string]string{
		"":                  filepath.Join(home, "public_html"),
		"sites/shop":        filepath.Join(home, "sites", "shop"),
		home + "/abs/child": filepath.Join(home, "abs", "child"),
	} {
		got, err := solver.TenantWebroot(home+"/", docroot)
		require.NoError(t, err, docroot)
		assert.Equal(t, solver.Webroot{Base: home, Dir: want}, got, docroot)
	}
	for _, docroot := range []string{"../other", "/etc", ".", "public html", "a;b"} {
		_, err := solver.TenantWebroot(home, docroot)
		require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot, docroot)
	}
}
