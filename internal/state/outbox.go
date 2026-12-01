package state

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"
)

// outboxBucket stores pending events waiting to be delivered to the
// panel. Keys are 8-byte big-endian sequence numbers (from bbolt's
// NextSequence) so bucket iteration is naturally FIFO.
const outboxBucket = "event_outbox"

// telemetryOutboxBucket holds periodic samples, such as tenant and mailbox
// usage, apart from other events. It takes its keys from outboxBucket's
// sequence, so the two buckets interleave in enqueue order.
const telemetryOutboxBucket = "event_outbox_telemetry"

// Outbox is a bounded, persistent FIFO queue of opaque byte payloads.
// It is the durable side of the agent→panel event flow: a drain loop
// reads pending entries, ships them upstream, then acks the ones the
// panel accepted. When the panel is unreachable the outbox absorbs
// the backlog up to its capacity; further enqueues evict the oldest
// entries so disk does not grow without bound.
//
// Telemetry is bounded separately, with the same capacity. Usage samples
// arrive tens of times per tenant per hour, so a shared bound would let a
// short panel outage evict every alert queued before it; a sample only ever
// evicts an older sample.
//
// Outbox is safe for concurrent use. A single process-wide mutex
// serialises Enqueue/Ack/Drain; this matches bbolt's own single-writer
// model and is more than fast enough for the event rates we expect.
type Outbox struct {
	store *Store
	cap   int
}

// OutboxEntry is one payload as retrieved by Drain.
type OutboxEntry struct {
	// Seq is the monotonically increasing sequence number assigned by
	// bbolt at Enqueue time. Stable across process restarts and usable
	// as the Ack identifier.
	Seq uint64

	// Data is the opaque byte payload supplied by the caller.
	Data []byte
}

// EnqueueResult reports what happened while appending one entry.
type EnqueueResult struct {
	// Seq is the sequence number assigned to the new entry.
	Seq uint64
	// Evicted is the number of older entries removed to make room.
	Evicted int
}

// NewOutbox constructs a bounded Outbox. cap must be positive — a
// zero-capacity outbox would never retain anything and is therefore
// always a programming error.
func NewOutbox(store *Store, capacity int) (*Outbox, error) {
	if store == nil {
		return nil, errors.New("state: outbox requires a non-nil store")
	}
	if capacity <= 0 {
		return nil, fmt.Errorf("state: outbox capacity must be positive, got %d", capacity)
	}
	return &Outbox{store: store, cap: capacity}, nil
}

// Enqueue stores data with a freshly allocated sequence number. If the
// outbox is at capacity the oldest entries are evicted to make room —
// this is explicit data loss, but it is strictly better than
// unbounded disk growth during an extended panel outage.
//
// The returned sequence is monotonic, unique within the bucket's
// lifetime, and stable across restarts.
func (o *Outbox) Enqueue(data []byte) (uint64, error) {
	result, err := o.EnqueueWithResult(data)
	return result.Seq, err
}

// EnqueueWithResult stores data and reports whether older entries
// were evicted to make room for it.
func (o *Outbox) EnqueueWithResult(data []byte) (EnqueueResult, error) {
	return o.enqueue(outboxBucket, data)
}

// EnqueueTelemetryWithResult stores a telemetry sample. At capacity it
// evicts the oldest sample, never another event.
func (o *Outbox) EnqueueTelemetryWithResult(data []byte) (EnqueueResult, error) {
	return o.enqueue(telemetryOutboxBucket, data)
}

func (o *Outbox) enqueue(bucket string, data []byte) (EnqueueResult, error) {
	var result EnqueueResult
	err := o.store.db.Update(func(tx *bbolt.Tx) error {
		sequence, err := tx.CreateBucketIfNotExists([]byte(outboxBucket))
		if err != nil {
			return err
		}
		b, err := tx.CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		// Evict oldest entries until we are strictly below cap so there
		// is room for the new one. We track the count locally rather
		// than re-reading bucket.Stats() each iteration — Stats() walks
		// pages each call, so the naive loop is both expensive and in
		// practice gives inconsistent counts mid-transaction.
		currentSize := b.Stats().KeyN
		for currentSize >= o.cap {
			c := b.Cursor()
			k, _ := c.First()
			if k == nil {
				break
			}
			if err := b.Delete(k); err != nil {
				return err
			}
			currentSize--
			result.Evicted++
		}
		seq, err := sequence.NextSequence()
		if err != nil {
			return err
		}
		result.Seq = seq
		key := make([]byte, 8)
		binary.BigEndian.PutUint64(key, seq)
		// Copy caller-owned data so later mutation by the caller does
		// not corrupt the stored entry. bbolt Put stores the bytes as-is.
		dataCopy := make([]byte, len(data))
		copy(dataCopy, data)
		return b.Put(key, dataCopy)
	})
	if err != nil {
		return EnqueueResult{}, fmt.Errorf("state: enqueue outbox entry: %w", err)
	}
	return result, nil
}

// Drain returns up to n oldest entries without removing them. The
// caller is expected to Ack the sequences it has successfully
// delivered; anything not ack'd remains available for retry.
//
// Drain allocates fresh copies of both the key bytes and the value
// bytes so the returned slices are safe to use outside the bbolt
// transaction that produced them.
func (o *Outbox) Drain(n int) ([]OutboxEntry, error) {
	if n <= 0 {
		return nil, nil
	}
	var out []OutboxEntry
	err := o.store.db.View(func(tx *bbolt.Tx) error {
		// Merge both buckets by key, which is the shared sequence.
		events := newOutboxCursor(tx.Bucket([]byte(outboxBucket)))
		telemetry := newOutboxCursor(tx.Bucket([]byte(telemetryOutboxBucket)))
		for len(out) < n {
			next := events
			if telemetry.k != nil && (events.k == nil || bytes.Compare(telemetry.k, events.k) < 0) {
				next = telemetry
			}
			if next.k == nil {
				return nil
			}
			dataCopy := make([]byte, len(next.v))
			copy(dataCopy, next.v)
			out = append(out, OutboxEntry{
				Seq:  binary.BigEndian.Uint64(next.k),
				Data: dataCopy,
			})
			next.advance()
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("state: drain outbox: %w", err)
	}
	return out, nil
}

// outboxCursor walks one outbox bucket, skipping malformed keys; they are
// left for an explicit purge if ever needed.
type outboxCursor struct {
	c    *bbolt.Cursor
	k, v []byte
}

func newOutboxCursor(b *bbolt.Bucket) *outboxCursor {
	oc := &outboxCursor{}
	if b == nil {
		return oc
	}
	oc.c = b.Cursor()
	oc.k, oc.v = oc.c.First()
	oc.skipMalformed()
	return oc
}

func (oc *outboxCursor) advance() {
	oc.k, oc.v = oc.c.Next()
	oc.skipMalformed()
}

func (oc *outboxCursor) skipMalformed() {
	for oc.k != nil && len(oc.k) != 8 {
		oc.k, oc.v = oc.c.Next()
	}
}

// Ack removes the given sequence numbers from the outbox. Missing
// sequences (already evicted or never present) are silently skipped —
// the operation is idempotent.
func (o *Outbox) Ack(seqs []uint64) error {
	if len(seqs) == 0 {
		return nil
	}
	err := o.store.db.Update(func(tx *bbolt.Tx) error {
		key := make([]byte, 8)
		for _, name := range []string{outboxBucket, telemetryOutboxBucket} {
			b := tx.Bucket([]byte(name))
			if b == nil {
				continue
			}
			for _, s := range seqs {
				binary.BigEndian.PutUint64(key, s)
				if err := b.Delete(key); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("state: ack outbox entries: %w", err)
	}
	return nil
}

// Size returns the current number of queued entries.
func (o *Outbox) Size() (int, error) {
	var n int
	err := o.store.db.View(func(tx *bbolt.Tx) error {
		for _, name := range []string{outboxBucket, telemetryOutboxBucket} {
			if b := tx.Bucket([]byte(name)); b != nil {
				n += b.Stats().KeyN
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("state: size outbox: %w", err)
	}
	return n, nil
}
