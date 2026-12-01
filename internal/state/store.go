package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

type Store struct {
	db          *bbolt.DB
	tenantLocks TenantLocks
}

// TenantLocks returns the per-tenant lock set every writer of this store's
// desired state and database admissions shares. There is one set per Store,
// so every component handed the agent's store serialises on the same locks.
func (s *Store) TenantLocks() *TenantLocks {
	return &s.tenantLocks
}

func Open(path string) (*Store, error) {
	return open(path, 0)
}

// open waits up to timeout for bbolt's exclusive lock on path; zero waits
// for as long as another process holds it.
func open(path string, timeout time.Duration) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	db, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("open bbolt: %w", err)
	}
	// bbolt has granted the exclusive lock, so this store's own snapshot
	// writer is not running.
	cleanTempFiles(filepath.Dir(path), storeSnapshotTempPattern(filepath.Base(path)),
		snapshotTempPattern, restoreTempPattern, preserveTempPattern)
	return &Store{db: db}, nil
}

// OpenReadOnly opens an existing state database for reading, waiting up to
// timeout for a running agent to release it.
func OpenReadOnly(path string, timeout time.Duration) (*Store, error) {
	db, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: true, Timeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("open bbolt: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Set(bucket, key string, value []byte) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		return b.Put([]byte(key), value)
	})
}

func (s *Store) Get(bucket, key string) ([]byte, error) {
	var val []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		v := b.Get([]byte(key))
		if v != nil {
			val = make([]byte, len(v))
			copy(val, v)
		}
		return nil
	})
	return val, err
}

func (s *Store) Delete(bucket, key string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		return b.Delete([]byte(key))
	})
}

func (s *Store) ForEach(bucket string, fn func(key, value []byte) error) error {
	return s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			keyCopy := make([]byte, len(k))
			copy(keyCopy, k)
			valCopy := make([]byte, len(v))
			copy(valCopy, v)
			return fn(keyCopy, valCopy)
		})
	})
}

// Update reads key, passes its value to fn and stores what fn returns, all
// in one write transaction. bbolt runs one write transaction at a time, so no
// other writer can change the value between the read and the write. fn gets
// nil for a missing key and owns the slice it is given. If fn returns an
// error nothing is written and Update returns that error. fn must not call
// back into the Store: it runs inside the transaction.
func (s *Store) Update(bucket, key string, fn func(old []byte) ([]byte, error)) error {
	return s.Transact(func(tx *Tx) error {
		old, err := tx.Get(bucket, key)
		if err != nil {
			return err
		}
		next, err := fn(old)
		if err != nil {
			return err
		}
		return tx.Put(bucket, key, next)
	})
}

// Transact runs fn in one write transaction, so everything fn reads and
// writes through tx, across any number of buckets and keys, happens as one
// step: no other writer runs in between, and if fn returns an error nothing
// is written. fn must not call back into the Store, and must not do slow
// work: every other writer waits for it.
func (s *Store) Transact(fn func(tx *Tx) error) error {
	return s.db.Update(func(btx *bbolt.Tx) error {
		return fn(&Tx{tx: btx})
	})
}

// View runs fn in one read-only transaction, so everything fn reads through
// tx comes from one consistent state. Writes through tx fail.
func (s *Store) View(fn func(tx *Tx) error) error {
	return s.db.View(func(btx *bbolt.Tx) error {
		return fn(&Tx{tx: btx})
	})
}

// Tx is the view of the store Transact or View hands to its function. It is only
// valid inside that function.
type Tx struct {
	tx *bbolt.Tx
}

// Get returns a copy of the value under key, or nil when there is none.
func (t *Tx) Get(bucket, key string) ([]byte, error) {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return nil, nil
	}
	v := b.Get([]byte(key))
	if v == nil {
		return nil, nil
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// Put stores value under key, creating the bucket if needed.
func (t *Tx) Put(bucket, key string, value []byte) error {
	b, err := t.tx.CreateBucketIfNotExists([]byte(bucket))
	if err != nil {
		return err
	}
	return b.Put([]byte(key), value)
}

// Delete removes key from bucket. A missing bucket or key is not an error.
func (t *Tx) Delete(bucket, key string) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return nil
	}
	return b.Delete([]byte(key))
}

// DeleteBucket removes bucket and everything in it. A missing bucket is not
// an error.
func (t *Tx) DeleteBucket(bucket string) error {
	err := t.tx.DeleteBucket([]byte(bucket))
	if errors.Is(err, bolterrors.ErrBucketNotFound) {
		return nil
	}
	return err
}

// ForEach calls fn with a copy of every key and value in bucket. A missing
// bucket has no entries.
func (t *Tx) ForEach(bucket string, fn func(key, value []byte) error) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return nil
	}
	return b.ForEach(func(k, v []byte) error {
		keyCopy := make([]byte, len(k))
		copy(keyCopy, k)
		valCopy := make([]byte, len(v))
		copy(valCopy, v)
		return fn(keyCopy, valCopy)
	})
}
