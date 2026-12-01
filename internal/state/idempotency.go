package state

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// idempotencyBucket is the bbolt bucket name where operation results are
// cached. Kept unexported so callers only reach the cache through the
// Idempotency API and the on-disk layout stays an implementation
// detail.
const idempotencyBucket = "operations"

// Idempotency is a TTL-bounded, persistent cache of operation results
// keyed by a panel-generated operation_id. It is the durable side of
// the dedup guarantee required by the panel→agent retry path: when the
// panel re-issues an ApplyChange after an RPC timeout, the agent returns
// the stored response from the first attempt instead of re-executing
// the change.
//
// Entries are stored in the main bbolt store so they survive restarts,
// because a retry may arrive after an agent crash-restart cycle.
//
// Entry layout on disk:
//
//	bytes[0:8]  expires_at (unix seconds, big-endian uint64)
//	bytes[8:]   opaque response payload supplied by the caller
//
// The caller owns the payload encoding — typically proto.Marshal of a
// response message — so the cache does not need to know the content
// shape and can be reused for any request/response pair later.
type Idempotency struct {
	store *Store
	ttl   time.Duration
	now   func() time.Time
}

// NewIdempotency constructs an Idempotency cache backed by store.
// A non-positive ttl is a programming error and is rejected here rather
// than producing a cache that silently never retains anything.
func NewIdempotency(store *Store, ttl time.Duration) (*Idempotency, error) {
	if store == nil {
		return nil, errors.New("state: idempotency requires a non-nil store")
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("state: idempotency ttl must be positive, got %s", ttl)
	}
	return &Idempotency{store: store, ttl: ttl, now: time.Now}, nil
}

// Get returns the cached response payload for opID. It returns
// (nil, nil) for a miss (including an expired entry, which is also
// deleted as a side effect so the bucket does not grow unbounded).
//
// A corrupt on-disk entry is treated as a miss and deleted. That is
// intentional: a cache miss is always safe (the caller re-executes);
// surfacing a read error up the RPC stack would turn a benign disk
// glitch into an end-user-visible failure.
func (i *Idempotency) Get(opID string) ([]byte, error) {
	if opID == "" {
		return nil, errors.New("state: idempotency Get requires a non-empty op_id")
	}
	data, err := i.store.Get(idempotencyBucket, opID)
	if err != nil {
		return nil, fmt.Errorf("state: read idempotency entry: %w", err)
	}
	if data == nil {
		return nil, nil
	}
	if len(data) < 8 {
		_ = i.store.Delete(idempotencyBucket, opID)
		return nil, nil
	}
	expiresUnix := int64(binary.BigEndian.Uint64(data[:8])) // #nosec G115 -- Unix timestamp, fits in int64 for ~292 billion years
	if i.now().Unix() >= expiresUnix {
		_ = i.store.Delete(idempotencyBucket, opID)
		return nil, nil
	}
	out := make([]byte, len(data)-8)
	copy(out, data[8:])
	return out, nil
}

// Put stores response under opID with the configured TTL. An entry for
// opID already present is overwritten; there is no compare-and-set —
// callers that care about concurrent duplicates should coalesce them
// at the call site (for example via singleflight) before reaching the
// cache.
func (i *Idempotency) Put(opID string, response []byte) error {
	if opID == "" {
		return errors.New("state: idempotency Put requires a non-empty op_id")
	}
	expiresUnix := i.now().Add(i.ttl).Unix()
	buf := make([]byte, 8+len(response))
	binary.BigEndian.PutUint64(buf[:8], uint64(expiresUnix)) // #nosec G115 -- Unix timestamp, positive for the next ~292 billion years
	copy(buf[8:], response)
	if err := i.store.Set(idempotencyBucket, opID, buf); err != nil {
		return fmt.Errorf("state: write idempotency entry: %w", err)
	}
	return nil
}

// Sweep walks the cache and deletes every entry whose TTL has elapsed
// (and any corrupt entries it encounters). It is intended to be called
// periodically from a background goroutine so that entries which are
// never re-accessed do not accumulate in the bucket.
//
// Collection and deletion happen in two phases — a read-only pass
// followed by individual delete transactions — so that writers can make
// progress alongside a long sweep.
func (i *Idempotency) Sweep() error {
	now := i.now().Unix()
	var toDelete []string
	if err := i.store.ForEach(idempotencyBucket, func(k, v []byte) error {
		if len(v) < 8 {
			toDelete = append(toDelete, string(k))
			return nil
		}
		if int64(binary.BigEndian.Uint64(v[:8])) <= now { // #nosec G115 -- Unix timestamp, positive range
			toDelete = append(toDelete, string(k))
		}
		return nil
	}); err != nil {
		return fmt.Errorf("state: sweep idempotency cache: %w", err)
	}
	for _, k := range toDelete {
		if err := i.store.Delete(idempotencyBucket, k); err != nil {
			return fmt.Errorf("state: delete expired idempotency entry %q: %w", k, err)
		}
	}
	return nil
}
