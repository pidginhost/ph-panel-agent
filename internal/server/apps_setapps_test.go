package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

// testManifestJSON returns a minimal valid app manifest JSON string for the
// given slug so tests can build SetAppsRequest payloads without duplicating
// the full manifest structure in every test case.
func testManifestJSON(slug string) string {
	return `{
		"slug": "` + slug + `",
		"name": "Test App",
		"version": "1.0.0",
		"fetch": {"url": "https://example.com/app.tar.gz", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "strip_components": 0},
		"inputs": [],
		"setup": "echo installed",
		"success": {}
	}`
}

func TestSetApps_TwoValidManifests(t *testing.T) {
	dir := t.TempDir()
	store := apps.NewStore(dir)
	svc := newProvisioningService(nil, nil, nil).withAppStore(store)

	res, err := svc.SetApps(context.Background(), &agentv1.SetAppsRequest{
		Apps: []*agentv1.AppManifest{
			{Slug: "wordpress", Version: "6.5.0", ManifestJson: testManifestJSON("wordpress")},
			{Slug: "joomla", Version: "4.4.0", ManifestJson: testManifestJSON("joomla")},
		},
	})
	require.NoError(t, err)
	assert.True(t, res.GetSuccess())
	assert.ElementsMatch(t, []string{"wordpress", "joomla"}, res.GetWritten())

	listed, err := store.List()
	require.NoError(t, err)
	slugs := make([]string, 0, len(listed))
	for _, m := range listed {
		slugs = append(slugs, m.Slug)
	}
	assert.ElementsMatch(t, []string{"wordpress", "joomla"}, slugs)
}

func TestSetApps_OneInvalidManifestRejectsAll(t *testing.T) {
	dir := t.TempDir()
	store := apps.NewStore(dir)
	svc := newProvisioningService(nil, nil, nil).withAppStore(store)

	// First call: seed one valid app so we can verify nothing partial-writes
	// and the store stays clean (empty) after the failing call.
	res, err := svc.SetApps(context.Background(), &agentv1.SetAppsRequest{
		Apps: []*agentv1.AppManifest{
			{Slug: "wordpress", Version: "6.5.0", ManifestJson: testManifestJSON("wordpress")},
			// "bad-app" has invalid JSON — parse will fail
			{Slug: "bad-app", Version: "1.0.0", ManifestJson: `{not valid json`},
		},
	})
	require.NoError(t, err)
	assert.False(t, res.GetSuccess())
	assert.Contains(t, res.GetMessage(), "bad-app")

	// Nothing should have been persisted.
	listed, err := store.List()
	require.NoError(t, err)
	assert.Empty(t, listed)
}

func TestSetApps_SchemaInvalidManifestRejectsAll(t *testing.T) {
	dir := t.TempDir()
	store := apps.NewStore(dir)
	svc := newProvisioningService(nil, nil, nil).withAppStore(store)

	// "broken" is valid JSON but fails Validate() (missing required fields).
	res, err := svc.SetApps(context.Background(), &agentv1.SetAppsRequest{
		Apps: []*agentv1.AppManifest{
			{Slug: "wordpress", Version: "6.5.0", ManifestJson: testManifestJSON("wordpress")},
			{Slug: "broken", Version: "1.0.0", ManifestJson: `{"slug":"broken","name":"Broken","version":"1.0.0","fetch":{"url":"http://insecure.example.com/a.tar.gz","sha256":"x"},"setup":"echo hi","success":{}}`},
		},
	})
	require.NoError(t, err)
	assert.False(t, res.GetSuccess())
	// Message must identify the problematic slug.
	assert.Contains(t, res.GetMessage(), "broken")

	listed, err := store.List()
	require.NoError(t, err)
	assert.Empty(t, listed)
}

func TestSetApps_NilStoreReturnsFailedPrecondition(t *testing.T) {
	svc := newProvisioningService(nil, nil, nil)
	// appStore is nil — must return FailedPrecondition.
	_, err := svc.SetApps(context.Background(), &agentv1.SetAppsRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}
