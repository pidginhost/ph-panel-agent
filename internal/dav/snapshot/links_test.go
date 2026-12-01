package snapshot

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func vcardWithUID(uid string) string {
	return "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:" + uid + "\r\nFN:" + uid + "\r\nEND:VCARD\r\n"
}

// snapshotOf runs one Snapshot for alice's home and returns the records,
// or the status the stream ended with. A stream that does not finish in
// time shows up as DeadlineExceeded.
func snapshotOf(t *testing.T, home string, kind agentv1.SnapshotKind) ([]*agentv1.SnapshotRecord, error) {
	t.Helper()
	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := client.Snapshot(ctx, &agentv1.SnapshotRequest{TenantId: "t1", MailboxAddress: "alice@example.org", Kind: kind})
	require.NoError(t, err)
	var records []*agentv1.SnapshotRecord
	for {
		rec, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return records, nil
		}
		if err != nil {
			return records, err
		}
		records = append(records, rec)
	}
}

// onWalk swaps once when a walker reaches its listing.
func onWalk(t *testing.T, swap func()) *bool {
	t.Helper()
	done := false
	snapshotHook = func(stage string) {
		if stage != "walk" || done {
			return
		}
		done = true
		swap()
	}
	t.Cleanup(func() { snapshotHook = nil })
	return &done
}

func swapForLink(t *testing.T, dir, target string) {
	t.Helper()
	require.NoError(t, os.Rename(dir, dir+".moved"))
	require.NoError(t, os.Symlink(target, dir))
}

// TestSnapshotDoesNotFollowSwappedDirectories swaps the directory a walker
// resolved for a link to another tenant's tree right before it lists or
// reads it. Resolving the path again by name as root would stream the
// other tenant's contacts or recipients to this tenant's index.
func TestSnapshotDoesNotFollowSwappedDirectories(t *testing.T) {
	t.Run("contacts", func(t *testing.T) {
		home := t.TempDir()
		seedAddressbook(t, home, "contacts", map[string]string{"alice.vcf": vcardWithUID("alice-own")})
		other := t.TempDir()
		seedAddressbook(t, other, "contacts", map[string]string{"bob.vcf": vcardWithUID("bob-private")})
		swapped := onWalk(t, func() {
			swapForLink(t, filepath.Join(home, ".dav", "addressbooks"), filepath.Join(other, ".dav", "addressbooks"))
		})

		records, err := snapshotOf(t, home, agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT)
		require.NoError(t, err)
		require.True(t, *swapped)
		uids := []string{}
		for _, rec := range records {
			uids = append(uids, rec.GetMetadata()["uid"])
		}
		assert.Equal(t, []string{"alice-own"}, uids)
	})

	t.Run("recipients", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".dav"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".dav", "recipient-history.ndjson"), []byte(`{"email_lower":"alice-own@example.org","hit_count":1}`+"\n"), 0o600))
		other := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(other, "recipient-history.ndjson"), []byte(`{"email_lower":"bob-private@example.org","hit_count":1}`+"\n"), 0o600))
		swapped := onWalk(t, func() { swapForLink(t, filepath.Join(home, ".dav"), other) })

		records, err := snapshotOf(t, home, agentv1.SnapshotKind_SNAPSHOT_KIND_RECIPIENT)
		require.NoError(t, err)
		require.True(t, *swapped)
		emails := []string{}
		for _, rec := range records {
			emails = append(emails, rec.GetMetadata()["email_lower"])
		}
		assert.Equal(t, []string{"alice-own@example.org"}, emails)
	})
}

// TestSnapshotRefusesFIFOsWithoutBlocking puts a FIFO where a walker
// expects a contact, the recipient history or the addressbooks directory.
// The walker must fail at once instead of blocking the RPC forever.
func TestSnapshotRefusesFIFOsWithoutBlocking(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind agentv1.SnapshotKind
		fifo string
	}{
		{"contact file", agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT, ".dav/addressbooks/contacts/fifo.vcf"},
		{"recipient history", agentv1.SnapshotKind_SNAPSHOT_KIND_RECIPIENT, ".dav/recipient-history.ndjson"},
		{"addressbooks directory", agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK, ".dav/addressbooks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			seedAddressbook(t, home, "contacts", nil)
			path := filepath.Join(home, tc.fifo)
			require.NoError(t, os.RemoveAll(path))
			require.NoError(t, syscall.Mkfifo(path, 0o600))

			_, err := snapshotOf(t, home, tc.kind)
			require.Error(t, err)
			assert.Equal(t, codes.Internal, status.Code(err), "err: %v", err)
		})
	}
}
