package state

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"go.etcd.io/bbolt"
)

const eventsBucket = "events"

// eventQueueCapacity bounds the EventService queue. The panel takes agent
// events from the control channel and does not poll EventService, so
// nothing acks this queue; without a cap it grows for the life of the
// state database.
const eventQueueCapacity = 1000

type QueuedEvent struct {
	ID        uint64    `json:"id"`
	Type      string    `json:"type"`
	Payload   []byte    `json:"payload"`
	Timestamp time.Time `json:"timestamp"`
}

// Queue is the bounded FIFO behind EventService. Once it holds its
// capacity, each Push drops the oldest events to admit the new one.
type Queue struct {
	store    *Store
	capacity int
}

func NewQueue(store *Store) *Queue {
	return newQueue(store, eventQueueCapacity)
}

func newQueue(store *Store, capacity int) *Queue {
	return &Queue{store: store, capacity: capacity}
}

// Trim bounds an existing backlog even if no producer ever pushes again.
// Startup calls it before exposing the legacy pull service.
func (q *Queue) Trim() error {
	return q.store.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(eventsBucket))
		if b == nil {
			return nil
		}
		_, err := trimEvents(b, q.capacity)
		return err
	})
}

func trimEvents(b *bbolt.Bucket, capacity int) (int, error) {
	dropped := 0
	// Stats walks every page and must be read before mutating the bucket.
	for size := b.Stats().KeyN; size > capacity; size-- {
		k, _ := b.Cursor().First()
		if k == nil {
			break
		}
		if err := b.Delete(k); err != nil {
			return 0, err
		}
		dropped++
	}
	return dropped, nil
}

func (q *Queue) Push(event QueuedEvent) error {
	dropped := 0
	err := q.store.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(eventsBucket))
		if err != nil {
			return err
		}
		dropped, err = trimEvents(b, q.capacity-1)
		if err != nil {
			return err
		}
		id, err := b.NextSequence()
		if err != nil {
			return err
		}
		event.ID = id
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		return b.Put(itob(id), data)
	})
	if err == nil && dropped > 0 {
		slog.Warn("event queue full; oldest events dropped",
			"dropped", dropped, "capacity", q.capacity, "type", event.Type)
	}
	return err
}

func (q *Queue) Peek(n int) ([]QueuedEvent, error) {
	var events []QueuedEvent
	err := q.store.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(eventsBucket))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(events) < n; k, v = c.Next() {
			var e QueuedEvent
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("unmarshal event: %w", err)
			}
			events = append(events, e)
		}
		return nil
	})
	return events, err
}

func (q *Queue) Ack(id uint64) error {
	return q.store.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(eventsBucket))
		if b == nil {
			return nil
		}
		return b.Delete(itob(id))
	})
}

func (q *Queue) Len() int {
	count := 0
	_ = q.store.db.View(func(tx *bbolt.Tx) error { //nolint:errcheck // best-effort count
		b := tx.Bucket([]byte(eventsBucket))
		if b == nil {
			return nil
		}
		count = b.Stats().KeyN
		return nil
	})
	return count
}

func itob(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}
