package dnscluster

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const (
	bucket = "dns_cluster"

	keyDesired         = "desired"          // sealed request of the high-water generation
	keyAppliedSnapshot = "applied_snapshot" // sealed request of the applied generation
	keyApplied         = "applied"
	keyJournal         = "journal"
	keyOwned           = "owned"
	keyEnrolled        = "enrolled"
	keyHighWater       = "generation_high_water"
	keyHighWaterDigest = "generation_high_water_digest"
	keyCSMPeers        = "csm_peers"
	resultPrefix       = "result/" // result/<20-digit generation>

	enrolledMarker = "1"
)

var (
	// ErrNoEncryptor means the state encryptor is unavailable, so the
	// sealed cluster state cannot be read or written.
	ErrNoEncryptor = errors.New("dns cluster state needs the state encryptor")
	// ErrStaleGeneration rejects a generation older than the accepted one.
	ErrStaleGeneration = errors.New("dns cluster generation is older than the accepted generation")
	// ErrDigestMismatch rejects the accepted generation with other content.
	ErrDigestMismatch = errors.New("dns cluster generation was accepted with a different digest")
	// ErrSnapshotMissing means a generation was accepted but its sealed
	// payload was discarded by a state key reset; the panel must send it again.
	ErrSnapshotMissing = errors.New("dns cluster snapshot was discarded; waiting for the panel to send it again")
	// ErrResultNotFound is returned for an unknown or superseded generation.
	ErrResultNotFound = errors.New("dns cluster result not found")
	// ErrJournalNotFound is returned for a generation without a journal.
	ErrJournalNotFound = errors.New("dns cluster journal not found")
)

// AcceptResult tells a new generation from a retry of the accepted one.
type AcceptResult int

const (
	AcceptNew AcceptResult = iota + 1
	AcceptRetry
)

// Step is the last apply phase completed for a generation.
type Step uint8

const (
	StepNone Step = iota // accepted, nothing applied yet
	StepPolicy
	StepFirewall
	StepListener
	StepCleanup
	StepComplete
)

// JournalRecord is the apply progress of one generation.
type JournalRecord struct {
	Generation   uint64   `json:"generation"`
	Step         Step     `json:"step"`
	CleanedZones []string `json:"cleaned_zones,omitempty"` // removed secondaries already purged, sorted
}

// AppliedRecord is a result stored for a generation. Revision increases with
// every write of that generation's result; the digest never changes.
type AppliedRecord struct {
	Generation uint64
	Digest     [32]byte
	Revision   uint64
	Response   *agentv1.ApplyDNSClusterResponse
}

// ObjectSet names Knot configuration the agent manages. Objects are Knot
// items as section[id], for example remote[phc-master-<hex>].
type ObjectSet struct {
	Objects        []string `json:"objects,omitempty"`
	PrimaryZones   []string `json:"primary_zones,omitempty"`   // tenant primaries bound to phc-primary
	SecondaryZones []string `json:"secondary_zones,omitempty"` // secondaries the agent created
}

// OwnedObjects is the durable ownership inventory. The embedded set is
// committed ownership. Pending holds creation intent recorded before the
// Knot transaction that creates it, so a crash between commit and SetOwned
// can be recovered by matching what exists; Purging holds owned secondaries
// whose purge has started. Ownership is never inferred from the phc- prefix.
type OwnedObjects struct {
	ObjectSet
	Pending ObjectSet `json:"pending"`
	Purging []string  `json:"purging,omitempty"`
	// Listen holds the server.listen-tls values the agent set. It may name
	// values a failed commit never wrote; it never misses one it did write.
	Listen []string `json:"listen,omitempty"`
	// ListenRestart is set with the listen-tls intent before its commit and
	// cleared once knotd restarted for it: at most one restart per value.
	ListenRestart bool `json:"listen_restart,omitempty"`
}

// Store persists DNS cluster state in the dns_cluster bucket. Snapshots are
// sealed with the state encryptor; bookkeeping records are not secret.
// Callers serialize apply work; each method is one bbolt transaction.
type Store struct {
	db  *state.Store
	enc *state.Encryptor
}

// NewStore opens the cluster state on db.
func NewStore(db *state.Store, enc *state.Encryptor) (*Store, error) {
	if db == nil {
		return nil, errors.New("dns cluster state needs a state store")
	}
	if enc == nil {
		return nil, ErrNoEncryptor
	}
	return &Store{db: db, enc: enc}, nil
}

// DiscardSecrets deletes the sealed snapshots inside tx, for a state key
// reset after their data key was lost. Enrollment, the generation high-water
// mark, ownership, journal and results stay, so the node fails closed until
// the panel sends the same or a newer generation again.
func DiscardSecrets(tx *state.Tx) error {
	for _, key := range []string{keyDesired, keyAppliedSnapshot} {
		if err := tx.Delete(bucket, key); err != nil {
			return fmt.Errorf("discard dns cluster %s: %w", key, err)
		}
	}
	return nil
}

// HasClusterState reports, inside tx, whether this node ever accepted a
// snapshot or is enrolled. A present but corrupt record counts, so a state
// key reset still tells the operator about the cluster step.
func HasClusterState(tx *state.Tx) (bool, error) {
	for _, key := range []string{keyEnrolled, keyHighWater} {
		v, err := tx.Get(bucket, key)
		if err != nil {
			return false, fmt.Errorf("read dns cluster %s: %w", key, err)
		}
		if v != nil {
			return true, nil
		}
	}
	return false, nil
}

// Accept stores req as the desired generation. A newer generation replaces
// desired state and starts a new journal; the accepted generation with the
// same digest is a retry, which also restores a discarded sealed payload.
// The caller validates req first; Accept recomputes its digest rather than
// trusting the request's.
func (s *Store) Accept(req *agentv1.ApplyDNSClusterRequest) (AcceptResult, error) {
	gen := req.GetGeneration()
	if gen == 0 {
		return 0, fmt.Errorf("%w: generation must be greater than zero", ErrInvalidSnapshot)
	}
	digest, err := ClusterDigest(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidSnapshot, err)
	}
	if !bytes.Equal(req.GetDigest(), digest[:]) {
		return 0, fmt.Errorf("%w: digest does not match the request", ErrInvalidSnapshot)
	}
	sealed, err := s.seal(req)
	if err != nil {
		return 0, err
	}
	var result AcceptResult
	err = s.db.Transact(func(tx *state.Tx) error {
		hw, hwDigest, err := readHighWater(tx)
		if err != nil {
			return err
		}
		switch {
		case hw > gen:
			return fmt.Errorf("%w: got %d, accepted %d", ErrStaleGeneration, gen, hw)
		case hw == gen && hwDigest != digest:
			return fmt.Errorf("%w: generation %d", ErrDigestMismatch, gen)
		case hw == gen:
			result = AcceptRetry
			return restoreSealed(tx, gen, sealed)
		}
		result = AcceptNew
		var g [8]byte
		binary.BigEndian.PutUint64(g[:], gen)
		puts := map[string][]byte{keyDesired: sealed, keyHighWater: g[:], keyHighWaterDigest: digest[:]}
		if participating(req) {
			puts[keyEnrolled] = []byte(enrolledMarker)
		}
		journal, err := json.Marshal(journalDisk{Version: recordVersion, JournalRecord: JournalRecord{Generation: gen}})
		if err != nil {
			return err
		}
		puts[keyJournal] = journal
		for k, v := range puts {
			if err := tx.Put(bucket, k, v); err != nil {
				return err
			}
		}
		return pruneResults(tx, gen)
	})
	if err != nil {
		return 0, fmt.Errorf("accept dns cluster generation %d: %w", gen, err)
	}
	return result, nil
}

// restoreSealed puts back payloads DiscardSecrets removed, for a replay of
// the accepted generation whose digest matched.
func restoreSealed(tx *state.Tx, gen uint64, sealed []byte) error {
	applied, err := readRecord(tx, keyApplied)
	if err != nil {
		return err
	}
	keys := []string{keyDesired}
	if applied.Generation == gen {
		keys = append(keys, keyAppliedSnapshot)
	}
	for _, key := range keys {
		v, err := tx.Get(bucket, key)
		if err != nil {
			return err
		}
		if v == nil {
			if err := tx.Put(bucket, key, sealed); err != nil {
				return err
			}
		}
	}
	return nil
}

func pruneResults(tx *state.Tx, gen uint64) error {
	var stale []string
	err := tx.ForEach(bucket, func(k, _ []byte) error {
		if key := string(k); strings.HasPrefix(key, resultPrefix) && key < resultKey(gen) {
			stale = append(stale, key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, key := range stale {
		if err := tx.Delete(bucket, key); err != nil {
			return err
		}
	}
	return nil
}

// HighWater returns the accepted generation and its digest, or zero values
// when no snapshot was ever accepted. It survives DiscardSecrets.
func (s *Store) HighWater() (uint64, [32]byte, error) {
	var gen uint64
	var digest [32]byte
	err := s.db.View(func(tx *state.Tx) error {
		var err error
		gen, digest, err = readHighWater(tx)
		return err
	})
	return gen, digest, err
}

// Desired returns the accepted request, nil when none was ever accepted, or
// ErrSnapshotMissing after its payload was discarded.
func (s *Store) Desired() (*agentv1.ApplyDNSClusterRequest, error) {
	return s.openSnapshot(keyDesired, keyHighWater)
}

// AppliedSnapshot returns the request of the last applied generation, nil
// when none was applied, or ErrSnapshotMissing after its payload was
// discarded.
func (s *Store) AppliedSnapshot() (*agentv1.ApplyDNSClusterRequest, error) {
	return s.openSnapshot(keyAppliedSnapshot, keyApplied)
}

func (s *Store) openSnapshot(key, marker string) (*agentv1.ApplyDNSClusterRequest, error) {
	var sealed, mark []byte
	err := s.db.View(func(tx *state.Tx) error {
		var err error
		if sealed, err = tx.Get(bucket, key); err != nil {
			return err
		}
		mark, err = tx.Get(bucket, marker)
		return err
	})
	switch {
	case err != nil:
		return nil, fmt.Errorf("read dns cluster %s: %w", key, err)
	case sealed == nil && mark == nil:
		return nil, nil
	case sealed == nil:
		return nil, ErrSnapshotMissing
	}
	plain, err := s.enc.Open(sealed)
	if err != nil {
		return nil, fmt.Errorf("open dns cluster %s: %w", key, err)
	}
	req := &agentv1.ApplyDNSClusterRequest{}
	if err := proto.Unmarshal(plain, req); err != nil {
		return nil, fmt.Errorf("decode dns cluster %s: %w", key, err)
	}
	return req, nil
}

// Applied returns the last applied generation's record, or a zero record
// when none was applied.
func (s *Store) Applied() (AppliedRecord, error) {
	var rec AppliedRecord
	err := s.db.View(func(tx *state.Tx) error {
		var err error
		rec, err = readRecord(tx, keyApplied)
		return err
	})
	return rec, err
}

// Result returns the stored result of gen. Unknown and superseded
// generations give ErrResultNotFound.
func (s *Store) Result(gen uint64) (AppliedRecord, error) {
	var rec AppliedRecord
	err := s.db.View(func(tx *state.Tx) error {
		var err error
		rec, err = readRecord(tx, resultKey(gen))
		return err
	})
	switch {
	case err != nil:
		return AppliedRecord{}, err
	case rec.Generation == 0:
		return AppliedRecord{}, fmt.Errorf("%w: generation %d", ErrResultNotFound, gen)
	case rec.Generation != gen:
		return AppliedRecord{}, fmt.Errorf("corrupt dns cluster result for generation %d", gen)
	}
	return rec, nil
}

// SetResult stores an interim or failed result for the accepted generation
// and advances its revision. Applied results go through MarkApplied.
func (s *Store) SetResult(gen uint64, resp *agentv1.ApplyDNSClusterResponse) error {
	switch resp.GetState() {
	case agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED,
		agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED_WITH_CONFLICTS:
		return fmt.Errorf("set dns cluster result for generation %d: state %s needs MarkApplied", gen, resp.GetState())
	}
	return s.db.Transact(func(tx *state.Tx) error {
		_, err := writeResult(tx, gen, resp)
		return err
	})
}

// MarkApplied records an applied or applied-with-conflicts result for the
// accepted generation: the result, the applied record, a sealed copy of
// the snapshot and a complete journal, in one transaction.
func (s *Store) MarkApplied(gen uint64, resp *agentv1.ApplyDNSClusterResponse) error {
	switch resp.GetState() {
	case agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED,
		agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED_WITH_CONFLICTS:
	default:
		return fmt.Errorf("mark dns cluster generation %d applied: state %s is not applied", gen, resp.GetState())
	}
	return s.db.Transact(func(tx *state.Tx) error {
		value, err := writeResult(tx, gen, resp)
		if err != nil {
			return err
		}
		sealed, err := tx.Get(bucket, keyDesired)
		if err != nil {
			return err
		}
		if sealed == nil {
			return ErrSnapshotMissing
		}
		if err := tx.Put(bucket, keyApplied, value); err != nil {
			return err
		}
		if err := tx.Put(bucket, keyAppliedSnapshot, sealed); err != nil {
			return err
		}
		return updateJournal(tx, gen, func(j *JournalRecord) { j.Step = StepComplete })
	})
}

// MarkStep records that phase step of gen finished.
func (s *Store) MarkStep(gen uint64, step Step) error {
	if step > StepComplete {
		return fmt.Errorf("mark dns cluster step: unknown step %d", step)
	}
	return s.db.Transact(func(tx *state.Tx) error {
		return updateJournal(tx, gen, func(j *JournalRecord) { j.Step = step })
	})
}

// MarkZoneCleanup records that the removed secondary zone was purged for gen.
func (s *Store) MarkZoneCleanup(gen uint64, zone string) error {
	if err := checkZone(zone); err != nil {
		return fmt.Errorf("mark dns cluster zone cleanup: zone %v", err)
	}
	return s.db.Transact(func(tx *state.Tx) error {
		return updateJournal(tx, gen, func(j *JournalRecord) {
			if i, found := slices.BinarySearch(j.CleanedZones, zone); !found {
				j.CleanedZones = slices.Insert(j.CleanedZones, i, zone)
			}
		})
	})
}

// Journal returns the journal of gen, or ErrJournalNotFound when the
// stored journal belongs to another generation.
func (s *Store) Journal(gen uint64) (JournalRecord, error) {
	var j JournalRecord
	err := s.db.View(func(tx *state.Tx) error {
		var err error
		j, err = readJournal(tx)
		return err
	})
	if err != nil {
		return JournalRecord{}, err
	}
	if j.Generation != gen || gen == 0 {
		return JournalRecord{}, fmt.Errorf("%w: generation %d", ErrJournalNotFound, gen)
	}
	return j, nil
}

// recordVersion marks the owned and journal records, so a stored null or
// empty object is corruption rather than an empty inventory.
const recordVersion = 1

type ownedDisk struct {
	Version int `json:"version"`
	OwnedObjects
}

type journalDisk struct {
	Version int `json:"version"`
	JournalRecord
}

// Owned returns the ownership inventory; an empty inventory only when none
// was ever stored.
func (s *Store) Owned() (OwnedObjects, error) {
	raw, err := s.db.Get(bucket, keyOwned)
	if err != nil || raw == nil {
		return OwnedObjects{}, err
	}
	var d ownedDisk
	if err := json.Unmarshal(raw, &d); err != nil {
		return OwnedObjects{}, fmt.Errorf("decode dns cluster ownership: %w", err)
	}
	if d.Version != recordVersion {
		return OwnedObjects{}, fmt.Errorf("corrupt dns cluster ownership: version %d", d.Version)
	}
	return d.OwnedObjects, nil
}

// SetOwned replaces the ownership inventory. Lists are stored sorted
// without duplicates; zone names must be canonical.
func (s *Store) SetOwned(o OwnedObjects) error {
	for _, set := range []*ObjectSet{&o.ObjectSet, &o.Pending} {
		for _, list := range []*[]string{&set.Objects, &set.PrimaryZones, &set.SecondaryZones} {
			*list = normalize(*list)
		}
		for _, obj := range set.Objects {
			if obj == "" || obj != strings.TrimSpace(obj) {
				return errors.New("set dns cluster ownership: empty or padded object id")
			}
		}
		for _, z := range slices.Concat(set.PrimaryZones, set.SecondaryZones) {
			if err := checkZone(z); err != nil {
				return fmt.Errorf("set dns cluster ownership: zone %v", err)
			}
		}
	}
	o.Listen = normalize(o.Listen)
	for _, v := range o.Listen {
		if v == "" || strings.ContainsAny(v, " \t\r\n") {
			return errors.New("set dns cluster ownership: empty or padded listener value")
		}
	}
	o.Purging = normalize(o.Purging)
	for _, z := range o.Purging {
		if err := checkZone(z); err != nil {
			return fmt.Errorf("set dns cluster ownership: zone %v", err)
		}
	}
	raw, err := json.Marshal(ownedDisk{Version: recordVersion, OwnedObjects: o})
	if err != nil {
		return fmt.Errorf("encode dns cluster ownership: %w", err)
	}
	return s.db.Transact(func(tx *state.Tx) error { return tx.Put(bucket, keyOwned, raw) })
}

func normalize(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

// Enrolled reports whether this node accepted a participating snapshot
// and has not been drained since (see EndEnrollment). An unreadable marker
// counts as enrolled so callers fail closed.
func (s *Store) Enrolled() bool {
	enrolled, err := ReadEnrolled(s.db)
	return err != nil || enrolled
}

// ReadEnrolled reads the enrollment marker from db. It needs no state
// encryptor, so a node whose state key is unavailable can still tell
// enrolled (fail closed) from never enrolled (standalone). Any value other
// than the marker is an error.
func ReadEnrolled(db *state.Store) (bool, error) {
	if db == nil {
		return false, errors.New("dns cluster enrollment needs a state store")
	}
	v, err := db.Get(bucket, keyEnrolled)
	switch {
	case err != nil:
		return false, fmt.Errorf("read dns cluster enrollment: %w", err)
	case v == nil:
		return false, nil
	case string(v) != enrolledMarker:
		return false, errors.New("corrupt dns cluster enrollment marker")
	}
	return true, nil
}

// EndEnrollment clears the enrollment marker once a withdrawal left
// nothing of the cluster on this node: no owned, pending or purging Knot
// object or zone, no listener value, and a recorded empty CSM peer set,
// which only a successful CSM apply that removed the fragment writes. It
// reports whether the marker was cleared; any unreadable record keeps it.
func (s *Store) EndEnrollment() (bool, error) {
	ended := false
	err := s.db.Transact(func(tx *state.Tx) error {
		raw, err := tx.Get(bucket, keyOwned)
		if err != nil {
			return err
		}
		if raw != nil {
			var d ownedDisk
			if err := json.Unmarshal(raw, &d); err != nil || d.Version != recordVersion {
				return errors.New("dns cluster ownership unreadable")
			}
			o := d.OwnedObjects
			if len(slices.Concat(o.Objects, o.PrimaryZones, o.SecondaryZones, o.Pending.Objects, o.Pending.PrimaryZones,
				o.Pending.SecondaryZones, o.Purging, o.Listen)) > 0 || o.ListenRestart {
				return nil
			}
		}
		raw, err = tx.Get(bucket, keyCSMPeers)
		if err != nil || raw == nil {
			return err
		}
		var peers csmPeersDisk
		if err := json.Unmarshal(raw, &peers); err != nil || peers.Version != recordVersion {
			return errors.New("dns cluster firewall peers unreadable")
		}
		if len(peers.Peers) > 0 {
			return nil
		}
		ended = true
		return tx.Delete(bucket, keyEnrolled)
	})
	if err != nil {
		return false, fmt.Errorf("end dns cluster enrollment: %w", err)
	}
	return ended, nil
}

type csmPeersDisk struct {
	Version int      `json:"version"`
	Peers   []string `json:"peers"`
}

// CSMPeers returns the peer addresses CSM may admit on TCP 853: those the
// last CSM apply installed, widened by any apply in flight. It is nil when
// no CSM apply was ever recorded. It survives DiscardSecrets.
func (s *Store) CSMPeers() ([]netip.Addr, error) {
	raw, err := s.db.Get(bucket, keyCSMPeers)
	if err != nil || raw == nil {
		return nil, err
	}
	var d csmPeersDisk
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("decode dns cluster firewall peers: %w", err)
	}
	if d.Version != recordVersion {
		return nil, fmt.Errorf("corrupt dns cluster firewall peers: version %d", d.Version)
	}
	out := make([]netip.Addr, 0, len(d.Peers))
	for _, p := range d.Peers {
		a, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("corrupt dns cluster firewall peers: %w", err)
		}
		out = append(out, a)
	}
	return out, nil
}

// SetCSMPeers records the peer addresses CSM may admit on TCP 853.
func (s *Store) SetCSMPeers(peers []netip.Addr) error {
	d := csmPeersDisk{Version: recordVersion, Peers: []string{}}
	for _, a := range peers {
		d.Peers = append(d.Peers, a.String())
	}
	d.Peers = slices.Compact(slices.Sorted(slices.Values(d.Peers)))
	raw, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("encode dns cluster firewall peers: %w", err)
	}
	return s.db.Transact(func(tx *state.Tx) error { return tx.Put(bucket, keyCSMPeers, raw) })
}

// HasSecondaries reports whether the agent owns, is creating or is purging
// secondary zones. Unreadable ownership counts as true so secondary
// monitoring stays on.
func (s *Store) HasSecondaries() bool {
	o, err := s.Owned()
	return err != nil || len(o.SecondaryZones) > 0 || len(o.Pending.SecondaryZones) > 0 || len(o.Purging) > 0
}

func (s *Store) seal(req *agentv1.ApplyDNSClusterRequest) ([]byte, error) {
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode dns cluster snapshot: %w", err)
	}
	sealed, err := s.enc.Seal(wire)
	if err != nil {
		return nil, fmt.Errorf("seal dns cluster snapshot: %w", err)
	}
	return sealed, nil
}

func resultKey(gen uint64) string { return fmt.Sprintf("%s%020d", resultPrefix, gen) }

func readHighWater(tx *state.Tx) (uint64, [32]byte, error) {
	var digest [32]byte
	g, err := tx.Get(bucket, keyHighWater)
	if err != nil {
		return 0, digest, err
	}
	d, err := tx.Get(bucket, keyHighWaterDigest)
	if err != nil {
		return 0, digest, err
	}
	if g == nil && d == nil {
		return 0, digest, nil
	}
	if len(g) != 8 || len(d) != 32 {
		return 0, digest, errors.New("corrupt dns cluster generation high-water mark")
	}
	return binary.BigEndian.Uint64(g), [32]byte(d), nil
}

type recordDisk struct {
	Generation uint64 `json:"generation"`
	Digest     []byte `json:"digest"`
	Revision   uint64 `json:"revision"`
	Response   []byte `json:"response"`
}

// readRecord decodes a result record, or returns a zero record when key is
// absent.
func readRecord(tx *state.Tx, key string) (AppliedRecord, error) {
	raw, err := tx.Get(bucket, key)
	if err != nil || raw == nil {
		return AppliedRecord{}, err
	}
	var d recordDisk
	if err := json.Unmarshal(raw, &d); err != nil {
		return AppliedRecord{}, fmt.Errorf("decode dns cluster %s: %w", key, err)
	}
	resp := &agentv1.ApplyDNSClusterResponse{}
	if err := proto.Unmarshal(d.Response, resp); err != nil {
		return AppliedRecord{}, fmt.Errorf("decode dns cluster %s response: %w", key, err)
	}
	if d.Generation == 0 || len(d.Digest) != 32 || resp.GetGeneration() != d.Generation {
		return AppliedRecord{}, fmt.Errorf("corrupt dns cluster %s", key)
	}
	return AppliedRecord{Generation: d.Generation, Digest: [32]byte(d.Digest), Revision: d.Revision, Response: resp}, nil
}

// writeResult stores resp as the next revision of the accepted generation's
// result and returns the encoded record.
func writeResult(tx *state.Tx, gen uint64, resp *agentv1.ApplyDNSClusterResponse) ([]byte, error) {
	if resp.GetGeneration() != gen {
		return nil, fmt.Errorf("dns cluster result for generation %d carries generation %d", gen, resp.GetGeneration())
	}
	digest, err := requireAccepted(tx, gen)
	if err != nil {
		return nil, err
	}
	prev, err := readRecord(tx, resultKey(gen))
	if err != nil {
		return nil, err
	}
	wire, err := proto.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("encode dns cluster result: %w", err)
	}
	value, err := json.Marshal(recordDisk{Generation: gen, Digest: digest[:], Revision: prev.Revision + 1, Response: wire})
	if err != nil {
		return nil, err
	}
	return value, tx.Put(bucket, resultKey(gen), value)
}

// requireAccepted returns the digest of gen when it is the accepted
// generation.
func requireAccepted(tx *state.Tx, gen uint64) ([32]byte, error) {
	hw, digest, err := readHighWater(tx)
	switch {
	case err != nil:
		return digest, err
	case gen < hw:
		return digest, fmt.Errorf("%w: generation %d, accepted %d", ErrStaleGeneration, gen, hw)
	case gen == 0 || gen != hw:
		return digest, fmt.Errorf("dns cluster generation %d was not accepted", gen)
	}
	return digest, nil
}

func readJournal(tx *state.Tx) (JournalRecord, error) {
	raw, err := tx.Get(bucket, keyJournal)
	if err != nil || raw == nil {
		return JournalRecord{}, err
	}
	var d journalDisk
	if err := json.Unmarshal(raw, &d); err != nil {
		return JournalRecord{}, fmt.Errorf("decode dns cluster journal: %w", err)
	}
	if d.Version != recordVersion || d.Generation == 0 || d.Step > StepComplete {
		return JournalRecord{}, fmt.Errorf("corrupt dns cluster journal: version %d, generation %d, step %d", d.Version, d.Generation, d.Step)
	}
	return d.JournalRecord, nil
}

func updateJournal(tx *state.Tx, gen uint64, fn func(*JournalRecord)) error {
	if _, err := requireAccepted(tx, gen); err != nil {
		return err
	}
	j, err := readJournal(tx)
	if err != nil {
		return err
	}
	if j.Generation != gen {
		return fmt.Errorf("%w: generation %d", ErrJournalNotFound, gen)
	}
	fn(&j)
	raw, err := json.Marshal(journalDisk{Version: recordVersion, JournalRecord: j})
	if err != nil {
		return err
	}
	return tx.Put(bucket, keyJournal, raw)
}
