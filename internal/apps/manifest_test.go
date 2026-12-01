package apps_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

// validSHA256 is a valid 64-character lowercase hex SHA-256 digest used in test fixtures.
// The value is irrelevant since URL fetches are not real in unit tests.
const validSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func validManifestJSON() []byte {
	return []byte(`{
	  "slug":"wordpress","name":"WordPress","version":"6.7.1",
	  "fetch":{"url":"https://wordpress.org/wordpress-6.7.1.tar.gz","sha256":"` + validSHA256 + `","strip_components":1},
	  "inputs":[{"key":"site_title","label":"Site title","type":"text","required":true},
	            {"key":"admin_password","label":"Pass","type":"password","required":true,"secret":true},
	            {"key":"locale","label":"Lang","type":"select","default":"en_US",
	             "options":[{"value":"en_US","label":"English"}]}],
	  "setup":"wp core install",
	  "success":{"installed_marker":"wp-config.php","url_template":"{{ site.url }}/wp-admin"}
	}`)
}

func TestParseAndValidateOK(t *testing.T) {
	m, err := apps.ParseManifest(validManifestJSON())
	require.NoError(t, err)
	require.NoError(t, m.Validate())
	assert.Equal(t, "wordpress", m.Slug)
	assert.Equal(t, 1, m.Fetch.StripComponents)
	assert.Len(t, m.Inputs, 3)
	assert.True(t, m.Inputs[1].Secret)
}

func TestValidateRejectsHTTPFetch(t *testing.T) {
	m, _ := apps.ParseManifest(validManifestJSON())
	m.Fetch.URL = "http://insecure/x.tar.gz"
	assert.ErrorContains(t, m.Validate(), "https")
}

func TestValidateRequiresSHA256(t *testing.T) {
	m, _ := apps.ParseManifest(validManifestJSON())
	m.Fetch.SHA256 = ""
	assert.ErrorContains(t, m.Validate(), "sha256")
}

func TestValidateRejectsInvalidSHA256(t *testing.T) {
	cases := []struct {
		name string
		sha  string
	}{
		{"empty", ""},
		{"too short", "abc123"},
		{"uppercase hex", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"path traversal", "../evil/../../../../etc/shadow"},
		{"63 chars", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"65 chars", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"non-hex", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := apps.ParseManifest(validManifestJSON())
			require.NoError(t, err)
			m.Fetch.SHA256 = tc.sha
			assert.ErrorContains(t, m.Validate(), "sha256", "expected sha256 validation error for %q", tc.sha)
		})
	}
}

func TestValidateRejectsNegativeStripComponents(t *testing.T) {
	m, err := apps.ParseManifest(validManifestJSON())
	require.NoError(t, err)
	m.Fetch.StripComponents = -1
	assert.ErrorContains(t, m.Validate(), "strip_components")
}

func TestValidateRejectsUnknownInputType(t *testing.T) {
	m, _ := apps.ParseManifest(validManifestJSON())
	m.Inputs[0].Type = "wormhole"
	assert.ErrorContains(t, m.Validate(), "input type")
}

func TestValidateSelectNeedsOptions(t *testing.T) {
	m, _ := apps.ParseManifest(validManifestJSON())
	m.Inputs[2].Options = nil
	assert.ErrorContains(t, m.Validate(), "options")
}

func TestValidateRejectsEmptySlugOrSetup(t *testing.T) {
	m, _ := apps.ParseManifest(validManifestJSON())
	m.Slug = ""
	assert.Error(t, m.Validate())
	m2, _ := apps.ParseManifest(validManifestJSON())
	m2.Setup = ""
	assert.ErrorContains(t, m2.Validate(), "setup")
}

func TestValidateSharedRequiresPrefix(t *testing.T) {
	// With table_prefix in a file template → valid
	m, err := apps.ParseManifest(validManifestJSON())
	require.NoError(t, err)
	m.Requirements.Database = &apps.DatabaseReq{Engine: "mysql", Required: true, Shared: true}
	m.Files = []apps.FileTemplate{
		{Path: "wp-config.php", Template: "CREATE TABLE {{ db.table_prefix }}posts (id INT);"},
	}
	assert.NoError(t, m.Validate())

	// Without table_prefix → error mentioning table_prefix
	m2, err := apps.ParseManifest(validManifestJSON())
	require.NoError(t, err)
	m2.Requirements.Database = &apps.DatabaseReq{Engine: "mysql", Required: true, Shared: true}
	m2.Files = []apps.FileTemplate{
		{Path: "wp-config.php", Template: "CREATE TABLE posts (id INT);"},
	}
	assert.ErrorContains(t, m2.Validate(), "table_prefix")

	// With table_prefix in env value (no-space variant) → valid
	m3, err := apps.ParseManifest(validManifestJSON())
	require.NoError(t, err)
	m3.Requirements.Database = &apps.DatabaseReq{Engine: "mysql", Required: true, Shared: true}
	m3.Env = map[string]string{"TABLE_PREFIX": "{{db.table_prefix}}"}
	assert.NoError(t, m3.Validate())
}

func TestValidateSharedRequiresRequired(t *testing.T) {
	m, err := apps.ParseManifest(validManifestJSON())
	require.NoError(t, err)
	m.Requirements.Database = &apps.DatabaseReq{Engine: "mysql", Required: false, Shared: true}
	assert.ErrorContains(t, m.Validate(), "database.required=true")
}
