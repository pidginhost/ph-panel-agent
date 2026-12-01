// Package backupcfg owns the panel-pushed backup configuration the
// agent persists locally. Credentials and the restic repo
// passphrase are sealed with state.Encryptor (AES-256-GCM via the
// agent KEK) before they hit bbolt; the encrypted blob is what
// lives on disk.
//
// Leaf package: depends on internal/state and internal/platform only. Callers (server,
// future backup runner) import it without risking the cycle they
// would hit if Store lived inside any consumer package.
package backupcfg

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const (
	backupBucket = "backup_config"
	backupKey    = "current"
)

// ResticRetryLock is how long a restic command waits for a repository lock
// that another restic process holds, such as a retention prune, before it
// fails. A backup holds the tenant lock while it runs, so the wait stays
// short; the next scheduled run retries a longer prune.
const ResticRetryLock = "5m"

// Restic builds the arguments of every restic invocation an agent client
// makes. The zero value is ready to use. On first use it asks the installed
// restic for its version and passes --retry-lock only when that release
// has it (0.16 and newer); Ubuntu 22.04 and Debian 12 ship older ones.
type Restic struct {
	mu        sync.Mutex
	probed    bool
	retryLock bool
}

// Args returns the subcommand, the global options the installed restic
// supports, then args.
func (r *Restic) Args(ctx context.Context, exec platform.Executor, subcommand string, args ...string) []string {
	out := make([]string, 0, len(args)+3)
	out = append(out, subcommand)
	if r.supportsRetryLock(ctx, exec) {
		out = append(out, "--retry-lock", ResticRetryLock)
	}
	return append(out, args...)
}

func (r *Restic) supportsRetryLock(ctx context.Context, exec platform.Executor) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.probed {
		res, err := exec.Run(ctx, "restic", "version")
		if err != nil || res.ExitCode != 0 {
			// Not cached: restic may be installed later, for example by
			// host bootstrap, or the probe may have been killed. Executor
			// reports nonzero exits (including signals) without a Go error.
			return false
		}
		r.probed = true
		r.retryLock = ResticSupportsRetryLock(res.Stdout)
	}
	return r.retryLock
}

var resticVersionRE = regexp.MustCompile(`^restic (\d+)\.(\d+)\.`)

// ResticSupportsRetryLock reports whether `restic version` output names a
// release with --retry-lock, which restic 0.16.0 added. Output it does not
// recognise counts as an older release.
func ResticSupportsRetryLock(versionOutput string) bool {
	m := resticVersionRE.FindStringSubmatch(strings.TrimSpace(versionOutput))
	if m == nil {
		return false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return false
	}
	return major > 0 || minor >= 16
}

// Settings is what the panel pushes via SetBackupConfig and what
// the runner reads at every backup tick. Credential fields share
// the same struct because SetBackupConfig carries and persists the
// whole effective config after merging omitted fields with the prior
// value.
type Settings struct {
	Enabled        bool   `json:"enabled"`
	S3Endpoint     string `json:"s3_endpoint"`
	S3Bucket       string `json:"s3_bucket"`
	S3Region       string `json:"s3_region"`
	S3AccessKey    string `json:"s3_access_key"`
	S3SecretKey    string `json:"s3_secret_key"`
	RepoURL        string `json:"repo_url"`
	RepoPassphrase string `json:"repo_passphrase"`
}

// Store persists Settings to bbolt under a sealed envelope. The
// store keeps an in-memory copy refreshed on every Set so the
// runner doesn't pay encrypt+bbolt round-trips per tick.
type Store struct {
	store     *state.Store
	encryptor *state.Encryptor

	mu       sync.RWMutex
	settings Settings
}

// Open constructs a store backed by `store` and `enc`. Reads the
// persisted settings into the cache; an empty bucket leaves the
// cache zero-valued (effectively "backups disabled"). A corrupt
// blob is logged and the cache stays zero-valued — the next
// SetBackupConfig push overwrites the bad record.
func Open(store *state.Store, enc *state.Encryptor) (*Store, error) {
	if store == nil {
		return nil, fmt.Errorf("backupcfg: nil state store")
	}
	if enc == nil {
		return nil, fmt.Errorf("backupcfg: nil encryptor")
	}
	bs := &Store{store: store, encryptor: enc}
	if err := bs.load(); err != nil {
		return nil, fmt.Errorf("load backup settings: %w", err)
	}
	return bs, nil
}

func (s *Store) load() error {
	sealed, err := s.store.Get(backupBucket, backupKey)
	if err != nil {
		return err
	}
	if len(sealed) == 0 {
		return nil
	}
	plain, err := s.encryptor.Open(sealed)
	if err != nil {
		slog.Warn("backupcfg: cannot decrypt persisted settings, ignoring", "error", err)
		return nil
	}
	var bs Settings
	if err := json.Unmarshal(plain, &bs); err != nil {
		slog.Warn("backupcfg: corrupt persisted settings, ignoring", "error", err)
		return nil
	}
	s.mu.Lock()
	s.settings = bs
	s.mu.Unlock()
	return nil
}

// Discard deletes the sealed settings inside tx, for a state key reset after
// the data key that sealed them was lost. The panel must push them again.
func Discard(tx *state.Tx) error {
	return tx.Delete(backupBucket, backupKey)
}

// Set persists `next` (sealed) and refreshes the in-memory cache.
// In-memory cache only updates after a successful disk write so a
// failed persist leaves callers using the prior sealed-on-disk
// value rather than a transient pushed-but-not-saved one.
func (s *Store) Set(next Settings) error {
	body, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	sealed, err := s.encryptor.Seal(body)
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if err := s.store.Set(backupBucket, backupKey, sealed); err != nil {
		return fmt.Errorf("persist: %w", err)
	}
	s.mu.Lock()
	s.settings = next
	s.mu.Unlock()
	return nil
}

// Get returns a snapshot of the current settings. Safe to call
// from any goroutine.
func (s *Store) Get() Settings {
	if s == nil {
		return Settings{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

// IsConfigured returns true when the operator has pushed config
// and enabled it. Phase 2 backup runner gates on this before
// spawning restic.
func (s *Store) IsConfigured() bool {
	if s == nil {
		return false
	}
	st := s.Get()
	return st.Enabled && st.RepoURL != "" && st.RepoPassphrase != ""
}
