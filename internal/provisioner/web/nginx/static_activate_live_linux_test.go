package nginx_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// TestActivateStaticWithLiveNginx activates versions against a real nginx
// master: a changed rule and the new files reach a client once
// ActivateStatic returned, and no request to a site being activated or to
// its neighbour fails while fifty of them change their rules.
func TestActivateStaticWithLiveNginx(t *testing.T) {
	n := newLiveStaticNode(t)
	n.startLiveNginx()
	n.guard()

	// Version i of a site shows its id, and redirects /old to /<id>.
	live := func(id string) nginx.LiveRelease {
		return nginx.LiveRelease{ID: id, HTMLFiles: 2, Config: parseConfig(t, fmt.Sprintf("[[redirects]]\nfrom = \"/old\"\nto = \"/%s\"\n", id))}
	}
	siteDir := func(site string) string { return filepath.Join(n.home, "sites", site) }
	// point replaces current as the worker does, as the tenant's link.
	point := func(site, id string) error {
		tmp := filepath.Join(siteDir(site), ".tmp-current")
		if err := os.Symlink(filepath.Join("releases", id), tmp); err != nil {
			return err
		}
		if err := os.Lchown(tmp, 1001, testTenantGID()); err != nil {
			return err
		}
		return os.Rename(tmp, filepath.Join(siteDir(site), "current"))
	}
	activation := func(site string, live nginx.LiveRelease) nginx.StaticActivation {
		return nginx.StaticActivation{Tenant: "alice", Site: site, Live: live, Mode: siteconfig.ModeAuto, Move: func(context.Context) (func(context.Context) error, error) {
			before, err := os.Readlink(filepath.Join(siteDir(site), "current"))
			if err != nil {
				return nil, err
			}
			return func(context.Context) error { return point(site, filepath.Base(before)) }, point(site, live.ID)
		}}
	}

	sites := []string{"neighbour.example"}
	for i := range 50 {
		sites = append(sites, fmt.Sprintf("s%02d.example", i))
	}
	tenant := n.tenant()
	for _, site := range sites {
		for _, id := range []string{releaseOne, releaseTwo, releaseThree} {
			dir := filepath.Join(siteDir(site), "releases", id)
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte(id), 0o644))
		}
		require.NoError(t, point(site, releaseOne))
		release := live(releaseOne)
		n.releases.set(site, &release, nil)
		tenant.Domains = append(tenant.Domains, staticSite(site, site, releaseOne, "auto"))
	}
	require.NoError(t, filepath.Walk(filepath.Join(n.home, "sites"), func(path string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, 1001, testTenantGID())
	}))
	n.provision(tenant)

	// A vhost allows 30 requests a second per address, so each client has
	// its own address.
	client := func(i int) *http.Client {
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(i))}}
		return &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{DisableKeepAlives: true, DialContext: dialer.DialContext},
		}
	}
	get := func(client *http.Client, site, path string) (status int, body, location string, err error) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1"+path, nil)
		if err != nil {
			return 0, "", "", err
		}
		req.Host = site
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", "", err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data), resp.Header.Get("Location"), err
	}
	// serves reports whether site shows version id's files and rules.
	serves := func(client *http.Client, site, files, rules string) bool {
		status, body, _, err := get(client, site, "/")
		redirect, _, location, redirectErr := get(client, site, "/old")
		return err == nil && redirectErr == nil && status == http.StatusOK && body == files &&
			redirect == http.StatusMovedPermanently && location == "http://"+site+"/"+rules
	}
	require.Eventually(t, func() bool { return serves(client(1), sites[50], releaseOne, releaseOne) }, 10*time.Second, 100*time.Millisecond)
	_, reloads := n.counts()

	// Clients keep asking for the neighbour and for every site in turn.
	var stop atomic.Bool
	var requests, failures atomic.Int64
	var clients sync.WaitGroup
	for c := range 20 {
		clients.Go(func() {
			client := client(100 + c)
			for i := 0; !stop.Load(); i++ {
				time.Sleep(40 * time.Millisecond)
				site := sites[0]
				if c%2 == 1 {
					site = sites[1+(c*17+i)%50]
				}
				status, body, _, err := get(client, site, "/")
				requests.Add(1)
				if err != nil || status != http.StatusOK || (body != releaseOne && body != releaseTwo) {
					failures.Add(1)
					t.Errorf("%s: status %d, body %q, error %v", site, status, body, err)
				}
			}
		})
	}

	var activations sync.WaitGroup
	for i, site := range sites[1:] {
		activations.Go(func() {
			if !assert.NoError(t, n.p.ActivateStatic(t.Context(), activation(site, live(releaseTwo)))) {
				return
			}
			// nginx takes the reload as a signal, so its new workers may
			// be a moment behind.
			client := client(1 + i)
			assert.Eventually(t, func() bool { return serves(client, site, releaseTwo, releaseTwo) }, 10*time.Second, 100*time.Millisecond, site)
		})
	}
	activations.Wait()
	stop.Store(true)
	clients.Wait()
	assert.Zero(t, failures.Load())
	assert.Greater(t, requests.Load(), int64(100))
	_, after := n.counts()
	assert.Equal(t, 2, after-reloads, "the first at once, the others together")
	t.Logf("%d requests during the activations", requests.Load())

	// A version with the rules in force: its files show at once, without a
	// reload.
	ordinary := live(releaseTwo)
	ordinary.ID = releaseThree
	require.NoError(t, n.p.ActivateStatic(t.Context(), activation(sites[1], ordinary)))
	assert.True(t, serves(client(200), sites[1], releaseThree, releaseTwo))
	_, last := n.counts()
	assert.Equal(t, after, last)
}
