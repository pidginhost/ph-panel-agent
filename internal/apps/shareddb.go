// Package apps installs pre-canned web applications inside an
// existing tenant's home directory. The first (and so far only)
// supported app is WordPress; the agent's AppInstallerService RPC
// surface invokes this from the panel.
package apps

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"

	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const (
	sharedDBBucket      = "shared_db"
	sharedDBPasswordLen = 24
)

// alphanumChars is the safe alphabet for generated passwords.
// No shell/SQL metacharacters — purely alphanumeric.
const alphanumChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// SharedDBCreds are the credentials for a tenant's shared database.
type SharedDBCreds struct {
	Name     string `json:"name"`
	User     string `json:"user"`
	Password string `json:"password"`
	Host     string `json:"host"`
}

// SharedDBOption is a functional option for NewSharedDBManager.
type SharedDBOption func(*SharedDBManager)

// WithGenPassword replaces the default crypto/rand alphanumeric password
// generator with fn. Intended for testing.
func WithGenPassword(fn func() (string, error)) SharedDBOption {
	return func(m *SharedDBManager) { m.genPass = fn }
}

// WithHost overrides the node-local DB host (default "localhost").
func WithHost(h string) SharedDBOption {
	return func(m *SharedDBManager) { m.host = h }
}

// SharedDBManager ensures a per-tenant shared database exists and returns its
// credentials, persisting them sealed (AES-256-GCM) in the state store so
// every shared install reuses the same database + credentials.
type SharedDBManager struct {
	mu       sync.Mutex
	store    *state.Store
	enc      *state.Encryptor
	ensureDB func(ctx context.Context, tenantID string, creds SharedDBCreds) error
	genPass  func() (string, error)
	host     string
}

// NewSharedDBManager constructs a SharedDBManager. ensureDB is called the
// first time a tenant's shared DB is needed, with the tenant it is for; the
// agent wires the real DB engine, tests inject a fake.
func NewSharedDBManager(
	store *state.Store,
	enc *state.Encryptor,
	ensureDB func(context.Context, string, SharedDBCreds) error,
	opts ...SharedDBOption,
) *SharedDBManager {
	m := &SharedDBManager{
		store:    store,
		enc:      enc,
		ensureDB: ensureDB,
		genPass:  defaultGenPass,
		host:     "localhost",
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Ensure returns the tenant's shared DB credentials. On first use it
// generates a password, calls ensureDB to create the database + user, and
// persists the credentials sealed under AES-256-GCM. On subsequent calls it
// loads and returns the persisted credentials without calling ensureDB again.
// The operation is idempotent. A mutex serialises concurrent Ensure calls so
// two simultaneous first-use calls for the same tenant cannot generate
// different passwords and create a mismatch between the DB and the stored creds.
func (m *SharedDBManager) Ensure(ctx context.Context, tenantID, _ string) (SharedDBCreds, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if tenantID == "" {
		return SharedDBCreds{}, fmt.Errorf("shareddb: tenant_id must not be empty")
	}

	raw, err := m.store.Get(sharedDBBucket, tenantID)
	if err != nil {
		return SharedDBCreds{}, fmt.Errorf("shareddb: load creds for %s: %w", tenantID, err)
	}

	if len(raw) > 0 {
		plain, err := m.enc.Open(raw)
		if err != nil {
			return SharedDBCreds{}, fmt.Errorf("shareddb: decrypt creds for %s: %w", tenantID, err)
		}
		var creds SharedDBCreds
		if err := json.Unmarshal(plain, &creds); err != nil {
			return SharedDBCreds{}, fmt.Errorf("shareddb: decode creds for %s: %w", tenantID, err)
		}
		return creds, nil
	}

	// First use: generate and persist.
	pw, err := m.genPass()
	if err != nil {
		return SharedDBCreds{}, fmt.Errorf("shareddb: generate password for %s: %w", tenantID, err)
	}
	name := db.SharedDatabaseName(tenantID)
	creds := SharedDBCreds{
		Name:     name,
		User:     name,
		Password: pw,
		Host:     m.host,
	}

	if err := m.ensureDB(ctx, tenantID, creds); err != nil {
		return SharedDBCreds{}, fmt.Errorf("shareddb: ensure database for %s: %w", tenantID, err)
	}

	body, err := json.Marshal(creds) // #nosec G117 -- plaintext fed directly into Seal(); never written to disk or logged in cleartext
	if err != nil {
		return SharedDBCreds{}, fmt.Errorf("shareddb: marshal creds for %s: %w", tenantID, err)
	}
	sealed, err := m.enc.Seal(body)
	if err != nil {
		return SharedDBCreds{}, fmt.Errorf("shareddb: seal creds for %s: %w", tenantID, err)
	}
	if err := m.store.Set(sharedDBBucket, tenantID, sealed); err != nil {
		return SharedDBCreds{}, fmt.Errorf("shareddb: persist creds for %s: %w", tenantID, err)
	}

	return creds, nil
}

// DiscardSealedCredentials deletes every sealed shared-database and Redis
// ACL credential inside tx, for a state key reset after the data key that
// sealed them was lost, and returns the tenants each set belonged to. The
// shared-database keys also record ownership of databases created before
// admission records existed, so those claims are recorded first. The next
// install that needs one of these credentials generates a new password.
func DiscardSealedCredentials(tx *state.Tx) (sharedDBTenants, redisACLTenants []string, err error) {
	if sharedDBTenants, err = bucketKeys(tx, sharedDBBucket); err != nil {
		return nil, nil, err
	}
	if redisACLTenants, err = bucketKeys(tx, redisACLBucket); err != nil {
		return nil, nil, err
	}
	if len(sharedDBTenants) > 0 {
		if err := orchestrator.RecordSharedDatabaseClaims(tx); err != nil {
			return nil, nil, fmt.Errorf("shareddb: record ownership: %w", err)
		}
	}
	for _, bucket := range []string{sharedDBBucket, redisACLBucket} {
		if err := tx.DeleteBucket(bucket); err != nil {
			return nil, nil, fmt.Errorf("delete %s: %w", bucket, err)
		}
	}
	return sharedDBTenants, redisACLTenants, nil
}

func bucketKeys(tx *state.Tx, bucket string) ([]string, error) {
	var keys []string
	err := tx.ForEach(bucket, func(key, _ []byte) error {
		keys = append(keys, string(key))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", bucket, err)
	}
	return keys, nil
}

// defaultGenPass generates a 24-character cryptographically random alphanumeric
// password. The alphabet contains only [A-Za-z0-9] so the result is safe in
// shell arguments and SQL statements without quoting.
func defaultGenPass() (string, error) {
	n := big.NewInt(int64(len(alphanumChars)))
	b := make([]byte, sharedDBPasswordLen)
	for i := range b {
		idx, err := rand.Int(rand.Reader, n)
		if err != nil {
			return "", fmt.Errorf("crypto/rand: %w", err)
		}
		b[i] = alphanumChars[idx.Int64()]
	}
	return string(b), nil
}

// EnsureSharedDatabase admits and provisions the app database while holding
// the tenant's lock, the one desired-state updates and migrations take, so it
// never interleaves with another change to the same tenant.
func EnsureSharedDatabase(ctx context.Context, store *state.Store, exec platform.Executor, tenantID string, creds SharedDBCreds) error {
	unlock, err := store.TenantLocks().Lock(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("shareddb: %w", err)
	}
	defer unlock()
	checker := db.NewProvisioner(map[string]platform.Executor{db.FamilyMariaDB: exec})
	objects := []db.Object{
		{Engine: db.FamilyMariaDB, Kind: db.KindDatabase, Name: creds.Name},
		{Engine: db.FamilyMariaDB, Kind: db.KindUser, Name: creds.User},
	}
	if err := orchestrator.AdmitDatabaseObjects(ctx, store, tenantID, objects, checker.CheckUnrecorded); err != nil {
		return err
	}
	_, err = db.NewMariaDBEngine(exec).SyncDatabase(ctx, provisioner.DatabaseInfo{
		Name: creds.Name, Engine: db.FamilyMariaDB, Username: creds.User, Password: creds.Password,
	}, nil)
	return err
}
