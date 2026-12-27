package quota

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReleaseLimits(t *testing.T) {
	for _, tc := range []struct{ disk, files, kb, inodes uint64 }{
		{512 << 20, 0, 2097152, 200000},
		{2 << 30, 80000, 8388608, 320000},
		{5 << 30, 10000, 20971520, 200000},
	} {
		got, err := releaseLimits(tc.disk, tc.files)
		require.NoError(t, err)
		assert.Equal(t, quotaLimits{blockHardKB: tc.kb, inodeHard: tc.inodes}, got)
	}
	for _, x := range [][2]uint64{{0, 1}, {math.MaxUint64, 0}, {512 << 20, math.MaxUint64}, {1, 0}} {
		_, err := releaseLimits(x[0], x[1])
		require.Error(t, err)
	}
}

func TestReleaseIdentity(t *testing.T) {
	ref := TenantRef{Username: "alice", UID: 1001, GID: 1001}
	const id = "00000000-1111-2222-3333-0123456789ab"
	require.NoError(t, checkReleaseIdentity(id, ref))
	for _, bad := range []string{"", "..", ".", "a/b", "lost+found", "../" + id, id + "\x00"} {
		require.Error(t, checkReleaseIdentity(bad, ref))
	}
	ref.UID = 0
	require.Error(t, checkReleaseIdentity(id, ref))
}

func TestReleaseSpaceForManagedPlans(t *testing.T) {
	for _, tc := range []struct {
		name             string
		diskMiB, needMiB uint64
	}{
		{"Launch", 512, 1536}, {"Plus", 2048, 6144}, {"Pro", 5120, 12544},
		{"Pro Max", 15360, 33024}, {"candidate boundary", 2304, 6912},
	} {
		t.Run(tc.name, func(t *testing.T) {
			need := tc.needMiB << 20
			require.NoError(t, checkReleaseSpace(tc.diskMiB<<20, need))
			require.Error(t, checkReleaseSpace(tc.diskMiB<<20, need-1))
		})
	}
}

func TestReleaseExistsNeedsTheMount(t *testing.T) {
	s := NewReleaseStore(t.TempDir())
	_, err := s.Exists(t.Context(), "00000000-1111-2222-3333-0123456789ab", TenantRef{Username: "alice", UID: 1001, GID: 1001, HomeDir: "/home/alice"})
	require.Error(t, err, "a folder that is no mount of its own is not an account without a folder")
}
