package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

type tarEntry struct {
	name string
	body string
}

func buildArchive(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     0o600,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func readEntries(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = string(body)
	}
	return out
}

func TestFilterMetadataKeepsConfigDropsPayload(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		{"cpmove-bob/cp/bob", "DNS=example.com\n"},
		{"cpmove-bob/userdata/main", "main_domain: example.com\n"},
		{"cpmove-bob/userdata/bob/example.com", "documentroot: /home/bob/public_html\n"},
		{"cpmove-bob/mysql.sql", "GRANT ALL PRIVILEGES ON `bob_wp`.* TO 'bob_wp'@'localhost';\n"},
		{"cpmove-bob/homedir/etc/example.com/passwd", "info:x:1000\n"},
		{"cpmove-bob/dnszones/example.com.db", "$TTL 14400\n"},
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	})

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(src), &out))
	got := readEntries(t, out.Bytes())

	require.Equal(t, "DNS=example.com\n", got["cpmove-bob/cp/bob"])
	require.Equal(t, "main_domain: example.com\n", got["cpmove-bob/userdata/main"])
	require.Contains(t, got, "cpmove-bob/userdata/bob/example.com")
	require.Contains(t, got, "cpmove-bob/mysql.sql")
	require.Contains(t, got, "cpmove-bob/homedir/etc/example.com/passwd")
	require.Contains(t, got, "cpmove-bob/dnszones/example.com.db")

	require.NotContains(t, got, "cpmove-bob/homedir/public_html/index.php",
		"document root payload must stay on the node")
	require.NotContains(t, got, "cpmove-bob/homedir/mail/example.com/info/cur/1.eml",
		"mail payload must stay on the node")
}

func TestFilterMetadataKeepsDumpNamesWithoutBodies(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/mysql/bob_shop.sql", "INSERT INTO orders VALUES (1);"},
	})

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(src), &out))
	got := readEntries(t, out.Bytes())

	// The panel's parser discovers databases from the entry name and never
	// reads the body, so the name must survive and the body must not.
	require.Contains(t, got, "cpmove-bob/mysql/bob_wp.sql")
	require.Contains(t, got, "cpmove-bob/mysql/bob_shop.sql")
	require.Empty(t, got["cpmove-bob/mysql/bob_wp.sql"])
	require.Empty(t, got["cpmove-bob/mysql/bob_shop.sql"])
}

func TestFilterMetadataRefusesOversizeConfig(t *testing.T) {
	huge := make([]byte, metadataLimitBytes+1)
	src := buildArchive(t, []tarEntry{{"cpmove-bob/cp/bob", string(huge)}})

	var out bytes.Buffer
	err := FilterMetadata(bytes.NewReader(src), &out)
	require.Error(t, err)
	require.Contains(t, err.Error(), "metadata exceeds")
	require.Equal(t, codes.ResourceExhausted, status.Code(err),
		"an oversize archive is a refusal the panel acts on, not a failure it retries")
}

// TestExtractMetadataCodesWhatItReturns: the filtered tar travels back out
// through a pipe, so an error raised inside the filter has to survive that trip
// with its code, and a node-side read failure has to arrive as this node's
// fault rather than as codes.Unknown, which the runner contract reads as
// retryable.
func TestExtractMetadataCodesWhatItReturns(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)

	t.Run("a refusal from the filter keeps its code", func(t *testing.T) {
		slot, err := st.Create("tenant-1", "", time.Hour)
		require.NoError(t, err)
		huge := make([]byte, metadataLimitBytes+1)
		require.NoError(t, os.WriteFile(slot.ArchivePath(),
			buildArchive(t, []tarEntry{{"cpmove-bob/cp/bob", string(huge)}}), 0o600))

		svc := NewService(Deps{StagingRoot: root, Staging: st})
		err = svc.ExtractMetadata(&agentv1.ExtractMetadataRequest{StagingId: slot.ID},
			&fakeExtractMetadataStream{failAfter: math.MaxInt})
		require.Error(t, err)
		require.Equal(t, codes.ResourceExhausted, status.Code(err))
	})

	t.Run("an unreadable archive is this node's fault", func(t *testing.T) {
		slot, err := st.Create("tenant-2", "", time.Hour)
		require.NoError(t, err)
		// Not a gzip stream: the filter fails on the very first read.
		require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("not a tarball"), 0o600))

		svc := NewService(Deps{StagingRoot: root, Staging: st})
		err = svc.ExtractMetadata(&agentv1.ExtractMetadataRequest{StagingId: slot.ID},
			&fakeExtractMetadataStream{failAfter: math.MaxInt})
		require.Error(t, err)
		require.Equal(t, codes.Internal, status.Code(err))
	})
}

// TestFilterMetadataBoundsAHeaderOnlyArchive: a dump entry contributes its
// name and no body at all, so a budget counting bodies alone bounds nothing.
// An archive naming enough dumps produces an unbounded header-only tar that
// the panel still has to buffer. The budget is passed in so the bound can be
// driven with a handful of entries instead of the tens of megabytes of archive
// the production limit would take.
func TestFilterMetadataBoundsAHeaderOnlyArchive(t *testing.T) {
	entries := make([]tarEntry, 0, 8)
	for i := range cap(entries) {
		entries = append(entries, tarEntry{fmt.Sprintf("cpmove-bob/mysql/bob_%d.sql", i), ""})
	}
	src := buildArchive(t, entries)

	var out bytes.Buffer
	err := filterMetadata(bytes.NewReader(src), &out, 4*metadataHeaderBytes)
	require.Error(t, err, "a tar of nothing but dump names must still be bounded")
	require.Contains(t, err.Error(), "metadata exceeds")

	// The same archive is well inside a budget that allows for all of it, so
	// the bound is the header accounting rather than a blanket refusal.
	out.Reset()
	require.NoError(t, filterMetadata(bytes.NewReader(src), &out, metadataLimitBytes))
	require.Len(t, readEntries(t, out.Bytes()), len(entries))
}

// TestFilterMetadataAnchorsMatchesToArchiveRoot pins the entries down to the
// cpmove-USER root (or no root at all): the panel's parser never reads
// config or dump entries buried inside a tenant's own document root, so a
// document root that happens to contain a "userdata/", "cp/", "mysql.sql",
// "dnszones/" or "mysql/*.sql" of its own must not be mistaken for cPanel's
// real control files.
func TestFilterMetadataAnchorsMatchesToArchiveRoot(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		// Deceptive tenant content: config-shaped names, but buried inside
		// the document root rather than at the archive root.
		{"cpmove-bob/homedir/public_html/userdata/config.php", "<?php $db='prod';"},
		{"cpmove-bob/homedir/public_html/wp-content/backups/mysql/dump.sql", "-- backup plugin dump"},
		{"cpmove-bob/homedir/public_html/mysql.sql", "-- not cPanel's grants file"},
		{"cpmove-bob/homedir/public_html/cp/bob", "not a cPanel user file"},
		{"cpmove-bob/homedir/public_html/dnszones/evil.db", "$TTL 1\n"},

		// Real cPanel config, anchored at the cpmove-USER root.
		{"cpmove-bob/cp/bob", "DNS=example.com\n"},
		{"cpmove-bob/userdata/main", "main_domain: example.com\n"},
		{"cpmove-bob/userdata/bob/example.com", "documentroot: /home/bob/public_html\n"},
		{"cpmove-bob/mysql.sql", "GRANT ALL PRIVILEGES ON `bob_wp`.* TO 'bob_wp'@'localhost';\n"},
		{"cpmove-bob/homedir/etc/example.com/passwd", "info:x:1000\n"},
		{"cpmove-bob/homedir/etc/example.com/quota", "0\n"},
		{"cpmove-bob/dnszones/example.com.db", "$TTL 14400\n"},
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/psql/bob_app.sql", "INSERT INTO orders VALUES (1);"},
	})

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(src), &out))
	got := readEntries(t, out.Bytes())

	for _, dropped := range []string{
		"cpmove-bob/homedir/public_html/userdata/config.php",
		"cpmove-bob/homedir/public_html/wp-content/backups/mysql/dump.sql",
		"cpmove-bob/homedir/public_html/mysql.sql",
		"cpmove-bob/homedir/public_html/cp/bob",
		"cpmove-bob/homedir/public_html/dnszones/evil.db",
	} {
		require.NotContains(t, got, dropped, "%s is tenant content, not cPanel config", dropped)
	}

	require.Equal(t, "DNS=example.com\n", got["cpmove-bob/cp/bob"])
	require.Equal(t, "main_domain: example.com\n", got["cpmove-bob/userdata/main"])
	require.Contains(t, got, "cpmove-bob/userdata/bob/example.com")
	require.Contains(t, got, "cpmove-bob/mysql.sql")
	require.Contains(t, got, "cpmove-bob/homedir/etc/example.com/passwd")
	require.Contains(t, got, "cpmove-bob/homedir/etc/example.com/quota")
	require.Contains(t, got, "cpmove-bob/dnszones/example.com.db")

	require.Contains(t, got, "cpmove-bob/mysql/bob_wp.sql")
	require.Empty(t, got["cpmove-bob/mysql/bob_wp.sql"])
	require.Contains(t, got, "cpmove-bob/psql/bob_app.sql")
	require.Empty(t, got["cpmove-bob/psql/bob_app.sql"])
}

// TestFilterMetadataMatchesRootlessArchive confirms the index-0-or-1
// tolerance is intentional, not accidental: an archive with no
// "cpmove-USER/" wrapper at all must still be recognised, matching the
// panel parser's own suffix-based matching.
func TestFilterMetadataMatchesRootlessArchive(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		{"userdata/main", "main_domain: example.com\n"},
		{"cp/bob", "DNS=example.com\n"},
	})

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(src), &out))
	got := readEntries(t, out.Bytes())

	require.Equal(t, "main_domain: example.com\n", got["userdata/main"])
	require.Equal(t, "DNS=example.com\n", got["cp/bob"])
}

// fakeExtractMetadataStream is a test double for
// agentv1.MigrationService_ExtractMetadataServer. Send fails once sends
// exceeds failAfter, simulating a client that goes away mid-stream.
type fakeExtractMetadataStream struct {
	failAfter int

	mu    sync.Mutex
	sends int
}

func (f *fakeExtractMetadataStream) Send(*agentv1.MetadataChunk) error {
	f.mu.Lock()
	f.sends++
	n := f.sends
	f.mu.Unlock()
	if n > f.failAfter {
		return errors.New("client gone")
	}
	return nil
}

func (f *fakeExtractMetadataStream) Context() context.Context        { return context.Background() }
func (f *fakeExtractMetadataStream) RecvMsg(m interface{}) error     { return nil }
func (f *fakeExtractMetadataStream) SendHeader(md metadata.MD) error { return nil }
func (f *fakeExtractMetadataStream) SendMsg(m interface{}) error     { return nil }
func (f *fakeExtractMetadataStream) SetHeader(md metadata.MD) error  { return nil }
func (f *fakeExtractMetadataStream) SetTrailer(md metadata.MD)       {}

// TestExtractMetadataReturnsSendErrorPromptly drives the scenario the
// pipe-close correction exists for: a client stream that fails partway
// through must not leave FilterMetadata's writer goroutine blocked forever
// in an undrained pw.Write. The staged archive is built large (1 MiB of
// incompressible random bytes, so gzip cannot collapse it) so the filtered
// output requires dozens of separate writes into the unbuffered pipe.
// Failing on the second Send, not the first, matters: the very first Send
// carries the tar header, and immediately after a first-Send failure the
// writer's next step is reading more of the *source* archive, not writing
// output, so the deferred close of that source file (a second, unrelated
// defer in ExtractMetadata) incidentally aborts it too, passing regardless of
// this fix. Only from the second chunk on is the writer genuinely parked in
// pw.Write when the reader gives up, which is what isolates the mechanism
// this test exists to protect.
//
// The RPC's own prompt return proves nothing about that goroutine: the
// reader's `return` after a failed Send happens unconditionally, whether or
// not the pipe's read half is ever closed (only closing it unblocks a
// writer parked in pw.Write). So the assertion that actually protects the
// fix is the goroutine count returning to baseline, not the RPC's return
// time.
func TestExtractMetadataReturnsSendErrorPromptly(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	body := make([]byte, 1<<20)
	_, err = rand.Read(body)
	require.NoError(t, err)
	src := buildArchive(t, []tarEntry{{"cpmove-bob/cp/bob", string(body)}})
	require.NoError(t, os.WriteFile(slot.ArchivePath(), src, 0o600))

	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})
	stream := &fakeExtractMetadataStream{failAfter: 1}

	baseline := runtime.NumGoroutine()

	done := make(chan error, 1)
	go func() {
		done <- svc.ExtractMetadata(&agentv1.ExtractMetadataRequest{StagingId: slot.ID}, stream)
	}()

	var rpcErr error
	select {
	case rpcErr = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ExtractMetadata did not return after a failed Send")
	}
	require.Error(t, rpcErr)
	require.Contains(t, rpcErr.Error(), "send metadata chunk")

	// A manual poll, not require.Eventually: Eventually runs its condition
	// in a freshly spawned goroutine on every tick, so runtime.NumGoroutine()
	// called from inside that condition always counts the checker goroutine
	// itself and can never observe a count back at baseline. Polling in the
	// test's own goroutine avoids that self-inflicted extra.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if n := runtime.NumGoroutine(); n <= baseline {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("FilterMetadata's writer goroutine leaked: goroutine count never returned to baseline (%d), still %d after ExtractMetadata returned",
				baseline, runtime.NumGoroutine())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
