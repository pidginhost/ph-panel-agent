package nginx

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// WAFAvailable is what the agent reports to the panel as the node's WAF
// capability, and the panel gates the per-domain WAF control on it. It must
// answer exactly what the vhost renderer fails closed on, so the panel never
// offers a control the node will reject.
func TestWAFAvailable(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  bool
	}{
		{
			name:  "host bootstrap converged",
			setup: func(t *testing.T, dir string) { writeWAFBaseFixture(t, dir) },
			want:  true,
		},
		{
			name:  "no marker (unsupported platform or bootstrap not run)",
			setup: func(t *testing.T, dir string) {},
			want:  false,
		},
		{
			name: "marker from a different agent version",
			setup: func(t *testing.T, dir string) {
				writeWAFBaseFixture(t, dir)
				require.NoError(t, os.WriteFile(filepath.Join(dir, wafReadyMarker), []byte("phpanel-waf-v0\n"), 0644))
			},
			want: false,
		},
		{
			name: "managed base file missing",
			setup: func(t *testing.T, dir string) {
				writeWAFBaseFixture(t, dir)
				require.NoError(t, os.Remove(filepath.Join(dir, "crs.conf")))
			},
			want: false,
		},
		{
			name: "managed base file truncated",
			setup: func(t *testing.T, dir string) {
				writeWAFBaseFixture(t, dir)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "csm-pack.conf"), nil, 0644))
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			assert.Equal(t, tt.want, WAFAvailable(dir))
		})
	}
}

// The probe answers a heartbeat; it must not create or modify anything on
// the host the way the provisioning path does.
func TestWAFAvailableDoesNotTouchTheTree(t *testing.T) {
	dir := t.TempDir()
	writeWAFBaseFixture(t, dir)
	before, err := os.ReadDir(dir)
	require.NoError(t, err)

	require.True(t, WAFAvailable(dir))

	after, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Equal(t, len(before), len(after))
	assert.NoDirExists(t, filepath.Join(dir, "domains"))
}
