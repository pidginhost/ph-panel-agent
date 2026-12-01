package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeqIncrementKeepsFileReadableAtSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spare   int
		compact bool
		wantErr bool
	}{
		{name: "exactly at limit", spare: 1},
		{name: "counter growth exceeds limit", wantErr: true},
		{name: "formatting exceeds limit", spare: -1, compact: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSeq(t)
			m := map[string]uint64{"alice@example.org:calendar": 9, "padding": 0}
			body, err := json.MarshalIndent(m, "", "  ")
			require.NoError(t, err)
			padding := strings.Repeat("x", maxSeqFileBytes-len(body)-1-tc.spare)
			delete(m, "padding")
			m["padding"+padding] = 0
			body, err = json.MarshalIndent(m, "", "  ")
			require.NoError(t, err)
			body = append(body, '\n')
			if tc.compact {
				var compact bytes.Buffer
				require.NoError(t, json.Compact(&compact, body))
				body = compact.Bytes()
			}
			require.LessOrEqual(t, len(body), maxSeqFileBytes)
			require.NoError(t, os.MkdirAll(s.metaDir, 0o700))
			path := filepath.Join(s.metaDir, seqFileName)
			require.NoError(t, os.WriteFile(path, body, 0o600))

			next, err := s.Increment(context.Background(), "alice@example.org", SeqKindCalendar)
			if tc.wantErr {
				assert.ErrorContains(t, err, "exceeds")
				assert.Zero(t, next)
				unchanged, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				assert.True(t, bytes.Equal(body, unchanged), "failed increment must preserve the original file")
			} else {
				require.NoError(t, err)
				assert.Equal(t, uint64(10), next)
			}
			got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
			require.NoError(t, err, "an increment must never leave an unreadable sequence file")
			if tc.wantErr {
				assert.Equal(t, uint64(9), got)
			} else {
				assert.Equal(t, uint64(10), got)
			}
		})
	}
}

func newSeq(t *testing.T) *Seq {
	t.Helper()
	paths, err := PathsFor(t.TempDir())
	require.NoError(t, err)
	return NewSeq(paths)
}

func TestSeqReadMissingReturnsZero(t *testing.T) {
	s := newSeq(t)
	got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), got)
}

func TestSeqIncrementAdvancesPerKey(t *testing.T) {
	s := newSeq(t)
	for i := uint64(1); i <= 3; i++ {
		got, err := s.Increment(context.Background(), "alice@example.org", SeqKindCalendar)
		require.NoError(t, err)
		assert.Equal(t, i, got)
	}
	got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(3), got)

	// A different (mailbox, kind) starts at 0 independently.
	got, err = s.Read(context.Background(), "alice@example.org", SeqKindAddressbook)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), got)
}

func TestSeqIncrementIsCaseInsensitiveOnMailbox(t *testing.T) {
	s := newSeq(t)
	_, err := s.Increment(context.Background(), "Alice@Example.org", SeqKindCalendar)
	require.NoError(t, err)
	got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got)
}

func TestSeqRejectsInvalidMailboxAddresses(t *testing.T) {
	s := newSeq(t)
	tests := []struct {
		name    string
		address string
	}{
		{name: "empty", address: ""},
		{name: "missing at", address: "alice"},
		{name: "missing local", address: "@example.org"},
		{name: "missing domain", address: "alice@"},
		{name: "multiple at", address: "alice@example.org@elsewhere.test"},
		{name: "path separator", address: "ali/ce@example.org"},
		{name: "colon", address: "ali:ce@example.org"},
		{name: "control", address: "ali\nce@example.org"},
		{name: "encoded slash", address: "ali%2fce@example.org"},
		{name: "leading local dot", address: ".alice@example.org"},
		{name: "trailing domain dot", address: "alice@example.org."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Increment(context.Background(), tc.address, SeqKindCalendar)
			require.Error(t, err)

			_, err = s.Read(context.Background(), tc.address, SeqKindCalendar)
			require.Error(t, err)
		})
	}
}

func TestSeqIncrementUnknownKindRejected(t *testing.T) {
	s := newSeq(t)
	_, err := s.Increment(context.Background(), "alice@example.org", "wrong-kind")
	require.Error(t, err)
}

func TestSeqReadEmptyFileReturnsZero(t *testing.T) {
	s := newSeq(t)
	require.NoError(t, os.MkdirAll(s.metaDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(s.metaDir, seqFileName), nil, 0600))

	got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), got)
}

func TestSeqReadRejectsTruncatedJSON(t *testing.T) {
	s := newSeq(t)
	require.NoError(t, os.MkdirAll(s.metaDir, 0700))
	require.NoError(t, os.WriteFile(
		filepath.Join(s.metaDir, seqFileName),
		[]byte(`{"alice@example.org:calendar":`),
		0600,
	))

	_, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)
}

func TestSeqReadRejectsTrailingJSONGarbage(t *testing.T) {
	s := newSeq(t)
	require.NoError(t, os.MkdirAll(s.metaDir, 0700))
	require.NoError(t, os.WriteFile(
		filepath.Join(s.metaDir, seqFileName),
		[]byte(`{"alice@example.org:calendar": 1} trailing`),
		0600,
	))

	_, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)
}

func TestSeqRejectsNonObjectJSON(t *testing.T) {
	s := newSeq(t)
	require.NoError(t, os.MkdirAll(s.metaDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(s.metaDir, seqFileName), []byte(`null`), 0600))

	_, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)

	require.NotPanics(t, func() {
		_, err = s.Increment(context.Background(), "alice@example.org", SeqKindCalendar)
	})
	require.Error(t, err)
}

func TestSeqIncrementRejectsOverflow(t *testing.T) {
	s := newSeq(t)
	require.NoError(t, os.MkdirAll(s.metaDir, 0700))
	body := []byte(fmt.Sprintf(`{"alice@example.org:calendar": %d}`, uint64(math.MaxUint64)))
	require.NoError(t, os.WriteFile(filepath.Join(s.metaDir, seqFileName), body, 0600))

	_, err := s.Increment(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)

	got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(math.MaxUint64), got)
}

func TestSeqIncrementConcurrentConverges(t *testing.T) {
	s := newSeq(t)
	const goroutines = 8
	const iter = 25
	var wg sync.WaitGroup
	var errCount atomic.Int32
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iter; j++ {
				if _, err := s.Increment(context.Background(), "alice@example.org", SeqKindCalendar); err != nil {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(0), errCount.Load())

	got, err := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(goroutines*iter), got)
}

func TestSeqIncrementConcurrentConvergesAcrossInstances(t *testing.T) {
	paths, err := PathsFor(t.TempDir())
	require.NoError(t, err)
	seqs := []*Seq{NewSeq(paths), NewSeq(paths), NewSeq(paths), NewSeq(paths)}
	const iter = 25
	var wg sync.WaitGroup
	var errCount atomic.Int32
	for _, seq := range seqs {
		wg.Add(1)
		go func(seq *Seq) {
			defer wg.Done()
			for i := 0; i < iter; i++ {
				if _, err := seq.Increment(context.Background(), "alice@example.org", SeqKindCalendar); err != nil {
					errCount.Add(1)
				}
			}
		}(seq)
	}
	wg.Wait()
	assert.Equal(t, int32(0), errCount.Load())

	got, err := seqs[0].Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(len(seqs)*iter), got)
}

func TestSeqReadWaitsForExclusiveWriterLock(t *testing.T) {
	s := newSeq(t)
	_, err := s.Increment(context.Background(), "alice@example.org", SeqKindCalendar)
	require.NoError(t, err)

	lockPath := filepath.Join(s.metaDir, seqFileName+".lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	require.NoError(t, err)
	defer lockFile.Close()
	require.NoError(t, syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX))

	require.NoError(t, os.WriteFile(
		filepath.Join(s.metaDir, seqFileName),
		[]byte(`{"alice@example.org:calendar": 2}`),
		0600,
	))

	type result struct {
		got uint64
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		got, readErr := s.Read(context.Background(), "alice@example.org", SeqKindCalendar)
		resultCh <- result{got: got, err: readErr}
	}()

	select {
	case res := <-resultCh:
		t.Fatalf("Read returned while exclusive lock was held: got=%d err=%v", res.got, res.err)
	case <-time.After(100 * time.Millisecond):
	}

	require.NoError(t, syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN))

	select {
	case res := <-resultCh:
		require.NoError(t, res.err)
		assert.Equal(t, uint64(2), res.got)
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not return after exclusive lock was released")
	}
}

func TestETagShape(t *testing.T) {
	got := ETag([]byte("BEGIN:VCARD\r\nVERSION:4.0\r\nEND:VCARD\r\n"))
	assert.Regexp(t, `^"[0-9a-f]{64}"$`, got)
	// idempotent
	again := ETag([]byte("BEGIN:VCARD\r\nVERSION:4.0\r\nEND:VCARD\r\n"))
	assert.Equal(t, got, again)
}

func TestETagDistinguishesBodies(t *testing.T) {
	a := ETag([]byte("a"))
	b := ETag([]byte("b"))
	assert.NotEqual(t, a, b)
}

func TestCTagFormatsSequence(t *testing.T) {
	assert.Equal(t, "0", CTag(0))
	assert.Equal(t, "42", CTag(42))
}
