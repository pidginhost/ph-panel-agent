package state

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openOutboxStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "outbox.state")
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestNewOutbox_RejectsNilStore(t *testing.T) {
	t.Parallel()
	_, err := NewOutbox(nil, 10)
	require.Error(t, err)
}

func TestNewOutbox_RejectsNonPositiveCap(t *testing.T) {
	t.Parallel()
	s := openOutboxStore(t)
	for _, cap := range []int{0, -1} {
		_, err := NewOutbox(s, cap)
		require.Errorf(t, err, "cap %d must be rejected", cap)
	}
}

func TestOutbox_EnqueueReturnsMonotonicallyIncreasingSeq(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	s1, err := ob.Enqueue([]byte("first"))
	require.NoError(t, err)
	s2, err := ob.Enqueue([]byte("second"))
	require.NoError(t, err)
	s3, err := ob.Enqueue([]byte("third"))
	require.NoError(t, err)

	assert.Greater(t, s2, s1)
	assert.Greater(t, s3, s2)
}

func TestOutbox_DrainReturnsFIFO(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	want := [][]byte{[]byte("a"), []byte("b"), []byte("c")}
	for _, w := range want {
		_, err := ob.Enqueue(w)
		require.NoError(t, err)
	}

	got, err := ob.Drain(10)
	require.NoError(t, err)
	require.Len(t, got, 3)
	for i, e := range got {
		assert.Equalf(t, want[i], e.Data, "entry %d out of order", i)
	}
}

func TestOutbox_DrainRespectsLimit(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	for i := 0; i < 10; i++ {
		_, err := ob.Enqueue([]byte{byte(i)})
		require.NoError(t, err)
	}

	got, err := ob.Drain(3)
	require.NoError(t, err)
	assert.Len(t, got, 3, "drain must cap at requested limit")
}

func TestOutbox_DrainIsNonDestructive(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	_, err = ob.Enqueue([]byte("keep me"))
	require.NoError(t, err)

	_, err = ob.Drain(10)
	require.NoError(t, err)

	// Drain a second time — the entry is still there.
	got, err := ob.Drain(10)
	require.NoError(t, err)
	assert.Len(t, got, 1, "drain must not delete entries on its own — only Ack does")
}

func TestOutbox_AckRemovesEntries(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	var seqs []uint64
	for i := 0; i < 3; i++ {
		s, err := ob.Enqueue([]byte{byte(i)})
		require.NoError(t, err)
		seqs = append(seqs, s)
	}

	// Ack the first two; the third should remain.
	require.NoError(t, ob.Ack(seqs[:2]))

	got, err := ob.Drain(10)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, seqs[2], got[0].Seq)
	assert.Equal(t, []byte{2}, got[0].Data)
}

func TestOutbox_AckTolerantOfMissingSeqs(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	s1, err := ob.Enqueue([]byte("x"))
	require.NoError(t, err)

	// Ack an id that never existed alongside one that did — tolerant.
	require.NoError(t, ob.Ack([]uint64{s1, 999_999}))

	got, err := ob.Drain(10)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestOutbox_SizeReflectsEnqueueAndAck(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 100)
	require.NoError(t, err)

	n, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 0, n)

	s1, err := ob.Enqueue([]byte("a"))
	require.NoError(t, err)
	_, err = ob.Enqueue([]byte("b"))
	require.NoError(t, err)

	n, err = ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	require.NoError(t, ob.Ack([]uint64{s1}))

	n, err = ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 1, n)
}

func TestOutbox_RingEvictionDropsOldest(t *testing.T) {
	t.Parallel()
	const cap = 5
	ob, err := NewOutbox(openOutboxStore(t), cap)
	require.NoError(t, err)

	// Enqueue 8 entries. The first 3 should be evicted; only the last
	// 5 should remain.
	for i := 0; i < 8; i++ {
		_, err := ob.Enqueue([]byte{byte(i)})
		require.NoError(t, err)
	}

	size, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, cap, size, "outbox must never exceed cap")

	got, err := ob.Drain(cap * 2)
	require.NoError(t, err)
	require.Len(t, got, cap)
	for i, e := range got {
		expected := byte(i + 3) // entries 0,1,2 evicted; 3..7 remain
		assert.Equalf(t, []byte{expected}, e.Data, "entry %d unexpected", i)
	}
}

func TestOutbox_EnqueueWithResultReportsEvictions(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 1)
	require.NoError(t, err)

	first, err := ob.EnqueueWithResult([]byte("first"))
	require.NoError(t, err)
	assert.Equal(t, 0, first.Evicted)
	assert.NotZero(t, first.Seq)

	second, err := ob.EnqueueWithResult([]byte("second"))
	require.NoError(t, err)
	assert.Equal(t, 1, second.Evicted)
	assert.Greater(t, second.Seq, first.Seq)

	got, err := ob.Drain(10)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, []byte("second"), got[0].Data)
}

func TestOutbox_PersistsAcrossReopen(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "outbox.state")

	s1, err := Open(path)
	require.NoError(t, err)
	ob1, err := NewOutbox(s1, 100)
	require.NoError(t, err)
	seq, err := ob1.Enqueue([]byte("persisted"))
	require.NoError(t, err)
	require.NoError(t, s1.Close())

	s2, err := Open(path)
	require.NoError(t, err)
	defer s2.Close()
	ob2, err := NewOutbox(s2, 100)
	require.NoError(t, err)

	got, err := ob2.Drain(10)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, seq, got[0].Seq, "sequence number must survive reopen")
	assert.Equal(t, []byte("persisted"), got[0].Data)
}

func TestOutbox_ConcurrentEnqueueSafe(t *testing.T) {
	t.Parallel()
	const cap = 10_000
	ob, err := NewOutbox(openOutboxStore(t), cap)
	require.NoError(t, err)

	const writers = 8
	const perWriter = 50

	seenSeqs := make(map[uint64]struct{}, writers*perWriter)
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(writers)
	for w := range writers {
		go func(w int) {
			defer wg.Done()
			for i := range perWriter {
				seq, err := ob.Enqueue([]byte{byte(w), byte(i)})
				if err != nil {
					t.Errorf("enqueue: %v", err)
					return
				}
				mu.Lock()
				if _, dup := seenSeqs[seq]; dup {
					t.Errorf("duplicate sequence %d", seq)
				}
				seenSeqs[seq] = struct{}{}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()

	size, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, writers*perWriter, size,
		"every concurrent enqueue must result in a stored entry")
}

// Usage samples arrive tens of times per tenant per hour. During a panel
// outage they must not push alerts out of the outbox; at capacity a sample
// evicts only an older sample.
func TestOutbox_TelemetryNeverEvictsEvents(t *testing.T) {
	t.Parallel()
	const cap = 3
	ob, err := NewOutbox(openOutboxStore(t), cap)
	require.NoError(t, err)

	_, err = ob.EnqueueWithResult([]byte("alert-1"))
	require.NoError(t, err)
	_, err = ob.EnqueueWithResult([]byte("alert-2"))
	require.NoError(t, err)
	evicted := 0
	for i := range 10 {
		res, err := ob.EnqueueTelemetryWithResult([]byte{'s', byte('0' + i)})
		require.NoError(t, err)
		evicted += res.Evicted
	}
	assert.Equal(t, 7, evicted)

	got, err := ob.Drain(100)
	require.NoError(t, err)
	var data []string
	for _, e := range got {
		data = append(data, string(e.Data))
	}
	assert.Equal(t, []string{"alert-1", "alert-2", "s7", "s8", "s9"}, data)
	size, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 5, size)
}

// Drain returns both kinds in enqueue order, and Ack removes either kind.
func TestOutbox_TelemetryDrainsInEnqueueOrder(t *testing.T) {
	t.Parallel()
	ob, err := NewOutbox(openOutboxStore(t), 10)
	require.NoError(t, err)

	var seqs []uint64
	for i, telemetry := range []bool{false, true, true, false, true} {
		enqueue := ob.EnqueueWithResult
		if telemetry {
			enqueue = ob.EnqueueTelemetryWithResult
		}
		res, err := enqueue([]byte{byte('a' + i)})
		require.NoError(t, err)
		seqs = append(seqs, res.Seq)
	}
	got, err := ob.Drain(100)
	require.NoError(t, err)
	require.Len(t, got, 5)
	for i, e := range got {
		assert.Equal(t, seqs[i], e.Seq)
		assert.Equal(t, []byte{byte('a' + i)}, e.Data)
	}
	limited, err := ob.Drain(2)
	require.NoError(t, err)
	assert.Equal(t, got[:2], limited)

	require.NoError(t, ob.Ack([]uint64{seqs[1], seqs[3]}))
	got, err = ob.Drain(100)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, []uint64{seqs[0], seqs[2], seqs[4]}, []uint64{got[0].Seq, got[1].Seq, got[2].Seq})
}
