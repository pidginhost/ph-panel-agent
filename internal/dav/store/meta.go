package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// Per-mailbox + kind sequence numbers ride in `.dav/.meta/seq.json`.
// The file is a flat map serialised as JSON: `{"<mailbox>:<kind>": 42, ...}`.
// Reads and writes take an advisory flock on a stable sidecar lock file before
// touching seq.json, so atomic replacement cannot move the locked inode.
const (
	seqFileName     = "seq.json"
	seqLockFileName = seqFileName + ".lock"
)

// SeqKinds enumerates the four index streams the DAV daemon emits.
const (
	SeqKindCalendar    = "calendar"
	SeqKindAddressbook = "addressbook"
	SeqKindRecipient   = "recipient"
	SeqKindDraft       = "draft"
)

// Seq reads and increments the per-mailbox sequence file under
// .dav/.meta/seq.json. Construct with NewSeq.
//
// The agent runs as root and the tenant owns .dav, so the tenant can put a
// link, a FIFO or anything else at any of these names at any time. Seq
// reaches .meta from the tenant home one entry at a time without following
// links (internal/tenantfs), never follows a link at the lock or sequence
// file, never blocks on a FIFO, and replaces seq.json with a new file
// instead of writing through whatever sits at that name.
type Seq struct {
	home    string
	metaDir string
}

// maxSeqFileBytes bounds how much of seq.json the agent reads. The tenant
// can write the file, and it holds a few counters per mailbox.
const maxSeqFileBytes = 4 << 20

// seqLockWait bounds the wait for the sequence lock. The agent holds it only
// for one small read or write; the tenant can hold it forever, and callers
// keep the tenant's other writers waiting meanwhile.
const seqLockWait = 5 * time.Second

// Queue local writers by home before polling the sidecar. Otherwise a
// writer can repeatedly reacquire the flock before a sleeping peer wakes
// up and exhaust that peer's deadline. The flock still covers other processes.
var seqWriters state.TenantLocks

// NewSeq returns a Seq for the tenant layout paths, as resolved by PathsFor.
func NewSeq(paths Paths) *Seq {
	return &Seq{home: paths.TenantHome, metaDir: paths.MetaDir}
}

// Read returns the current sequence number for (mailboxAddress, kind).
// Missing entries return 0 with no error so the first observer can
// treat 0 as "never advanced".
func (s *Seq) Read(ctx context.Context, mailboxAddress, kind string) (value uint64, err error) {
	key, err := validateSeqKey(mailboxAddress, kind)
	if err != nil {
		return 0, err
	}
	meta, err := s.openMeta(false)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, meta.Close()) }()

	lockCtx, cancel := context.WithTimeout(ctx, seqLockWait)
	defer cancel()
	lock, err := lockFile(lockCtx, meta, seqLockFileName, syscall.LOCK_SH, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		err = errors.Join(err, closeFileLock(lock))
	}()

	m, err := loadLocked(meta)
	if err != nil {
		return 0, err
	}
	return m[key], nil
}

// Increment advances (mailboxAddress, kind) by one and returns the
// new value. The whole read-modify-write executes under an advisory
// flock so concurrent agent processes converge.
func (s *Seq) Increment(ctx context.Context, mailboxAddress, kind string) (next uint64, err error) {
	key, err := validateSeqKey(mailboxAddress, kind)
	if err != nil {
		return 0, err
	}
	meta, err := s.openMeta(true)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, meta.Close()) }()

	lockCtx, cancel := context.WithTimeout(ctx, seqLockWait)
	defer cancel()
	release, err := seqWriters.Lock(lockCtx, s.home)
	if err != nil {
		return 0, fmt.Errorf("dav/store: wait for sequence writer: %w", err)
	}
	defer release()
	lock, err := lockFile(lockCtx, meta, seqLockFileName, syscall.LOCK_EX, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		err = errors.Join(err, closeFileLock(lock))
	}()

	m, err := loadLocked(meta)
	if err != nil {
		return 0, err
	}
	current := m[key]
	if current == math.MaxUint64 {
		return 0, fmt.Errorf("dav/store: seq value for %s overflows uint64", key)
	}
	next = current + 1
	m[key] = next
	if err := writeSeqFile(meta, m); err != nil {
		return 0, err
	}
	return next, nil
}

// openMeta opens .dav/.meta below the tenant home. With create, missing
// directories are made with mode 0700; without it, a missing one satisfies
// errors.Is(err, fs.ErrNotExist).
func (s *Seq) openMeta(create bool) (meta *tenantfs.Dir, err error) {
	home, err := tenantfs.OpenRoot(s.home)
	if err != nil {
		return nil, fmt.Errorf("dav/store: open tenant home for %s: %w", s.metaDir, err)
	}
	defer func() {
		if closeErr := home.Close(); closeErr != nil {
			err = errors.Join(err, closeErr, meta.Close())
			meta = nil
		}
	}()
	if create {
		meta, err = home.EnsurePath(0o700, nil, DAVDir, MetaSubdir)
	} else {
		meta, err = home.OpenPath(DAVDir, MetaSubdir)
	}
	if err != nil {
		return nil, fmt.Errorf("dav/store: open meta dir %s: %w", s.metaDir, err)
	}
	return meta, nil
}

// loadLocked reads seq.json from meta. A missing file is an empty map; a
// link, a FIFO or any other non-regular file is an error, found without
// blocking.
func loadLocked(meta *tenantfs.Dir) (map[string]uint64, error) {
	f, _, err := meta.OpenFile(seqFileName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]uint64{}, nil
		}
		return nil, fmt.Errorf("dav/store: open seq file: %w", err)
	}
	defer f.Close() //nolint:errcheck
	return readSeqFile(f)
}

func readSeqFile(f *os.File) (map[string]uint64, error) {
	body, err := io.ReadAll(io.LimitReader(f, maxSeqFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("dav/store: read seq file: %w", err)
	}
	if len(body) > maxSeqFileBytes {
		return nil, fmt.Errorf("dav/store: seq file exceeds %d bytes", maxSeqFileBytes)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return map[string]uint64{}, nil
	}

	m := map[string]uint64{}
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("dav/store: decode seq file: %w", err)
	}
	if m == nil {
		return nil, errors.New("dav/store: seq file must contain a JSON object")
	}
	return m, nil
}

// writeSeqFile replaces seq.json in meta with a synced new file, whatever
// entry sits at that name.
func writeSeqFile(meta *tenantfs.Dir, m map[string]uint64) error {
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("dav/store: marshal seq file: %w", err)
	}
	body = append(body, '\n')
	if len(body) > maxSeqFileBytes {
		return fmt.Errorf("dav/store: seq file exceeds %d bytes", maxSeqFileBytes)
	}
	err = meta.ReplaceFile(seqFileName, tenantfs.ReplaceOptions{
		TempPrefix: seqFileName + ".tmp-",
		Perm:       0o600,
		Sync:       true,
	}, func(w io.Writer) error {
		_, err := w.Write(body)
		return err
	})
	if err != nil {
		return fmt.Errorf("dav/store: replace seq file: %w", err)
	}
	return nil
}

func validateSeqKey(mailboxAddress, kind string) (string, error) {
	mailbox, err := canonicalMailboxAddress(mailboxAddress)
	if err != nil {
		return "", err
	}
	switch kind {
	case SeqKindCalendar, SeqKindAddressbook, SeqKindRecipient, SeqKindDraft:
		return seqKey(mailbox, kind), nil
	default:
		return "", fmt.Errorf("dav/store: unknown seq kind %q", kind)
	}
}

func canonicalMailboxAddress(mailboxAddress string) (string, error) {
	address := strings.ToLower(strings.TrimSpace(mailboxAddress))
	if address == "" {
		return "", errors.New("dav/store: mailbox address is empty")
	}
	if strings.Count(address, "@") != 1 {
		return "", fmt.Errorf("dav/store: invalid mailbox address %q", mailboxAddress)
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok || local == "" || domain == "" {
		return "", fmt.Errorf("dav/store: invalid mailbox address %q", mailboxAddress)
	}
	if local != strings.TrimSpace(local) || domain != strings.TrimSpace(domain) {
		return "", fmt.Errorf("dav/store: invalid mailbox address %q", mailboxAddress)
	}
	if !safeMailboxAddressSegment(local) || !safeMailboxAddressSegment(domain) {
		return "", fmt.Errorf("dav/store: invalid mailbox address %q", mailboxAddress)
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("dav/store: invalid mailbox address %q", mailboxAddress)
	}
	return address, nil
}

func safeMailboxAddressSegment(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	if strings.ContainsAny(value, "/\\\x00:") {
		return false
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func seqKey(canonicalMailbox, kind string) string {
	return canonicalMailbox + ":" + kind
}

// ETag returns the canonical strong HTTP entity-tag for a resource body. The
// value is a quoted lowercase SHA-256 hex digest so PROPFIND and conditional
// request consumers can use it directly.
func ETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// CTag returns the WebDAV collection content tag for (mailbox, kind).
// Format: `<seq-value>`, plain decimal digits. The CalDAV / CardDAV
// CTag extension treats the value as opaque, so any change-detecting
// monotonic counter satisfies the contract.
func CTag(seq uint64) string {
	return fmt.Sprintf("%d", seq)
}
