package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"

	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
)

// Default renewal knobs. A cert issued with a 1-year validity is
// renewed starting 30 days before expiry, leaving ~30 days of slack
// if the panel is briefly unreachable. The check cadence is 6 hours
// — frequent enough to act on a network partition that starts in the
// renewal window, infrequent enough that an idle healthy fleet isn't
// hammering the panel.
const (
	DefaultRenewalCheckInterval = 6 * time.Hour
	DefaultRenewalThreshold     = 30 * 24 * time.Hour
	DefaultRenewalRetryDelay    = 30 * time.Minute
)

// Renewer is the agent-side cert-renewal loop. Constructed once at
// startup; `Run` blocks on a ticker and exits when ctx is cancelled.
//
// The renewer shares the same gRPC connection as the heartbeat loop
// (dial once, reuse for multiple RPCs) so a reconnect after cert
// rotation lands on the panel naturally the next time either loop
// issues a call — nothing needs to re-dial.
type Renewer struct {
	client    panelv1.ControlServiceClient
	certStore *server.CertStore
	emitter   *Emitter
	nodeID    string
	certPath  string
	keyPath   string
	caPath    string

	// Thresholds. Exported so `main` can shorten them in tests without
	// reaching into package state.
	CheckInterval time.Duration
	Threshold     time.Duration
	RetryDelay    time.Duration

	logger *slog.Logger

	// Injected for tests — production passes nil to get the real
	// implementations.
	now         func() time.Time
	readCert    func(path string) (*x509.Certificate, error)
	writePair   func(certPath, keyPath string, certPEM, keyPEM []byte) error
	loadKeyPair func(certPath, keyPath string) (tls.Certificate, error)
}

// RenewerConfig bundles the paths + identity the renewer needs at
// construction. Injecting via a config struct keeps the constructor
// signature from growing ten positional args.
type RenewerConfig struct {
	Client    panelv1.ControlServiceClient
	CertStore *server.CertStore
	Emitter   *Emitter
	NodeID    string
	CertPath  string
	KeyPath   string
	CAPath    string
	Logger    *slog.Logger
}

// NewRenewer builds a Renewer. Every field in cfg is required; a nil
// client or certStore is a programming bug and panics rather than
// letting the agent start and silently never renew.
func NewRenewer(cfg RenewerConfig) *Renewer {
	if cfg.Client == nil {
		panic("control: Renewer needs a non-nil ControlServiceClient")
	}
	if cfg.CertStore == nil {
		panic("control: Renewer needs a non-nil CertStore")
	}
	if cfg.NodeID == "" {
		panic("control: Renewer needs a non-empty NodeID")
	}
	if cfg.CertPath == "" || cfg.KeyPath == "" || cfg.CAPath == "" {
		panic("control: Renewer needs CertPath, KeyPath, CAPath")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Renewer{
		client:        cfg.Client,
		certStore:     cfg.CertStore,
		emitter:       cfg.Emitter,
		nodeID:        cfg.NodeID,
		certPath:      cfg.CertPath,
		keyPath:       cfg.KeyPath,
		caPath:        cfg.CAPath,
		CheckInterval: DefaultRenewalCheckInterval,
		Threshold:     DefaultRenewalThreshold,
		RetryDelay:    DefaultRenewalRetryDelay,
		logger:        logger,
		now:           time.Now,
		readCert:      readCertFile,
		writePair:     writeCertAndKey,
		loadKeyPair:   tls.LoadX509KeyPair,
	}
}

// Run blocks until ctx is cancelled. On every tick it checks whether
// the current cert is within Threshold of expiry; if so, renews. An
// immediate check happens on entry so a freshly-started agent with a
// cert already in the renewal window renews promptly rather than
// waiting the full CheckInterval.
func (r *Renewer) Run(ctx context.Context) {
	r.logger.Info("cert renewer started",
		"check_interval", r.CheckInterval,
		"threshold", r.Threshold,
	)

	// Eager first check so an already-expiring cert is rotated on
	// startup rather than on the first tick.
	r.tick(ctx)

	ticker := time.NewTicker(r.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.logger.Info("cert renewer stopped", "reason", ctx.Err())
			return
		case <-ticker.C:
			r.tick(ctx)
		}
	}
}

// tick is the single-iteration work unit. Extracted so Run is a tiny
// scheduler and the renewal logic is directly testable. Errors are
// logged and surfaced as events but never propagated — the renewer's
// job is to keep trying, not to abort on a transient failure.
func (r *Renewer) tick(ctx context.Context) {
	cert, err := r.readCert(r.certPath)
	if err != nil {
		r.logger.Warn("cert renewer: read current cert failed", "error", err)
		return
	}
	due := cert.NotAfter.Sub(r.now())
	if due > r.Threshold {
		r.logger.Debug("cert renewer: not due",
			"not_after", cert.NotAfter, "due_in", due,
		)
		return
	}

	r.logger.Info("cert renewer: renewing",
		"not_after", cert.NotAfter, "due_in", due,
	)
	r.emit("cert_renewal_started", "info", "agent cert within renewal window")

	if err := r.renew(ctx); err != nil {
		r.logger.Error("cert renewer: renewal failed", "error", err)
		r.emit("cert_renewal_failed", "error", err.Error())
		// RetryDelay is applied indirectly: the next tick runs after
		// CheckInterval. For a faster retry on transient failures, a
		// caller may lower CheckInterval or add an explicit fast-
		// retry scheduler — out of scope for this PR, the 6h cadence
		// still gives ~30 retries before a 7-day slack disappears.
		return
	}
	r.logger.Info("cert renewer: renewal succeeded")
	r.emit("cert_renewed", "info", "agent cert renewed")
}

// renew executes the end-to-end rotation: generate key, sign CSR with
// the panel, write new materials, hot-swap the CertStore. Failures
// before Swap leave the old materials intact — the caller sees
// "unchanged, retry later". Failures after Swap are impossible by
// construction: the Swap is the last step and cannot error.
func (r *Renewer) renew(ctx context.Context) error {
	key, err := identity.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	csrDER, err := identity.CreateRenewalCSR(key, r.nodeID)
	if err != nil {
		return fmt.Errorf("create csr: %w", err)
	}

	resp, err := r.client.RenewCert(ctx, &panelv1.CertRenewalRequest{
		NodeId: r.nodeID,
		Csr:    csrDER,
	}, grpc.WaitForReady(true))
	if err != nil {
		return fmt.Errorf("panel renew rpc: %w", err)
	}
	if len(resp.GetCertPem()) == 0 {
		return errors.New("panel returned empty cert_pem")
	}

	keyPEM, err := identity.MarshalKeyPEM(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}

	// Buffer the old cert + key from disk so we can roll back if the
	// new materials don't load cleanly. Without this, a `loadKeyPair`
	// failure after `writePair` succeeded leaves the agent in a
	// silently-broken state: the on-disk pair is the new generation,
	// the in-memory CertStore still serves the old, and the next tick
	// reads the fresh on-disk expiry and skips renewal — so the old
	// CertStore stays stale forever, until restart fails because the
	// new key/cert pair was actually mismatched.
	oldCertBytes, oldErr := os.ReadFile(r.certPath) // #nosec G304 -- agent's own cert path from config
	if oldErr != nil {
		// First-ever renewal on a fresh agent that has no prior cert
		// at certPath would only happen in tests; production always
		// has a bootstrap cert already. We log and proceed without a
		// rollback buffer rather than abort, since the worst case
		// (no rollback available, loadKeyPair fails) is no worse
		// than today's behaviour.
		r.logger.Warn("cert renewer: cannot read old cert for rollback buffer", "error", oldErr)
	}
	oldKeyBytes, _ := os.ReadFile(r.keyPath) // #nosec G304 -- agent's own key path from config

	// Write cert + key. Both land via a temp-and-rename dance inside
	// writePair so a crash mid-write doesn't leave the old key with a
	// new cert (or vice versa).
	if err := r.writePair(r.certPath, r.keyPath, resp.GetCertPem(), keyPEM); err != nil {
		return fmt.Errorf("write cert/key: %w", err)
	}

	// Load into a tls.Certificate ready for Swap. If this fails, roll
	// back the on-disk materials to the buffered old generation so the
	// next tick sees the (still-valid) old cert and tries renewal
	// again. Rollback failures are escalated as an error event so an
	// operator notices — the agent is now serving a cert that the
	// next reload will reject.
	tlsCert, err := r.loadKeyPair(r.certPath, r.keyPath)
	if err != nil {
		if oldCertBytes != nil && oldKeyBytes != nil {
			rbErr := r.writePair(r.certPath, r.keyPath, oldCertBytes, oldKeyBytes)
			if rbErr != nil {
				r.logger.Error("cert renewer: rollback after load failure failed",
					"load_err", err, "rollback_err", rbErr)
				return fmt.Errorf("load new keypair: %w (rollback also failed: %v)", err, rbErr)
			}
			r.logger.Warn("cert renewer: rolled back to old cert/key after load failure", "load_err", err)
		}
		return fmt.Errorf("load new keypair: %w", err)
	}

	// CA pool is unchanged — the agent keeps the original bootstrap
	// CA. Re-read from disk so the Swap receives a coherent pool
	// object (the existing pool is internal to CertStore and not
	// directly retrievable).
	caPool, err := loadCAPool(r.caPath)
	if err != nil {
		return fmt.Errorf("load CA pool: %w", err)
	}

	r.certStore.Swap(tlsCert, caPool)
	r.logger.Info("cert rotated",
		"not_after", resp.GetNotAfter().AsTime(),
	)
	return nil
}

// emit sends a runtime event through the agent's event emitter. A
// nil emitter (tests, dev builds without full wiring) drops the event
// silently — the renewer's logs still carry the same information.
func (r *Renewer) emit(eventType, severity, message string) {
	if r.emitter == nil {
		return
	}
	r.emitter.Emit(Event{
		Type:     eventType,
		Severity: severity,
		Message:  message,
	})
}

// readCertFile is the production reader. The extra indirection via
// the struct field is for tests — injecting a stub lets us drive the
// loop without touching the filesystem.
func readCertFile(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the agent's own cert file configured via AgentConfig
	if err != nil {
		return nil, fmt.Errorf("read cert: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no CERTIFICATE block in cert file")
	}
	return x509.ParseCertificate(block.Bytes)
}

// writeCertAndKey stages the new materials through a per-file
// temp-and-rename dance. Each file ends up atomic on its own; the
// cert+key pair is NOT cross-file atomic because POSIX gives no
// primitive for that. A crash between the two renames leaves a
// mismatched pair on disk, and the next tls.LoadX509KeyPair will
// fail loudly — correct behaviour, since the agent should refuse to
// start serving with mismatched materials.
func writeCertAndKey(certPath, keyPath string, certPEM, keyPEM []byte) error {
	if err := atomicWrite(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if err := atomicWrite(certPath, certPEM, 0600); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("mktemp: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close tmp: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("chmod tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

func loadCAPool(caPath string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(caPath) // #nosec G304 -- caPath is the agent's own ca-cert.pem path from AgentConfig
	if err != nil {
		return nil, fmt.Errorf("read ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("ca file contains no usable PEM blocks")
	}
	return pool, nil
}
