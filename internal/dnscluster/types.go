package dnscluster

import "errors"

// PrimaryTemplate is the Knot template that carries this node's NOTIFY
// and transfer permissions for its tenant primary zones.
const PrimaryTemplate = "phc-primary"

// ErrUnownedObject means Knot holds an object with the agent's prefix that
// the agent never recorded creating. Nothing is changed.
var ErrUnownedObject = errors.New("knot object uses the agent prefix but is not agent-owned")

// ErrManagedZone refuses a manual change to a zone the DNS cluster
// manages: a tenant primary it publishes, or a copy this node serves.
var ErrManagedZone = errors.New("zone is managed by the DNS cluster; move the account instead")

// ErrSecondaryZone refuses a write to a zone this node holds as a DNS
// cluster secondary: its data comes only from the primary.
var ErrSecondaryZone = errors.New("zone is a secondary copy and cannot be written here")

// ErrOperatorListener means server.listen-tls holds a value the agent did
// not set. The agent neither takes it over nor removes it.
var ErrOperatorListener = errors.New("knot transfer listener has a value the agent did not set")

// ErrDefaultTemplate means Knot's template[default] carries settings the
// primary template does not copy, such as DNSSEC signing. Binding tenant
// primaries to the primary template would drop them, so the primary role
// is refused until the operator moves them.
var ErrDefaultTemplate = errors.New("knot template[default] has settings the dns cluster primary template cannot keep")

// ErrListenerMismatch means knotd's TCP 853 sockets do not match its
// configuration although it was restarted for that configuration. Another
// restart would not change them, so it is not retried.
var ErrListenerMismatch = errors.New("knot transfer listener sockets do not match after its restart")

// Conflict reasons a Knot apply reports for one zone.
const (
	ConflictLocalPrimary     = "local tenant primary"
	ConflictUnmanagedZone    = "unmanaged zone exists"
	ConflictOperatorTemplate = "zone uses operator template"
	ConflictSecondaryLimit   = "zone overrides secondary size limits"
)

// Conflict is a zone the snapshot asks for that Knot cannot take safely.
// The zone keeps its current configuration.
type Conflict struct {
	Zone   string
	Reason string
}

// ClusterKnotResult is what one Knot cluster apply did. Added and Removed
// name secondary zones; removed secondaries stay configured and serving
// until their purge.
type ClusterKnotResult struct {
	Changed   bool
	Added     []string
	Removed   []string
	Conflicts []Conflict
}

// CSMEnforcement is whether CSM limits DNS transfers on TCP 853 to the
// cluster peers. Reasons block activation; Warnings list single trusted
// hosts that CSM admits on every port, 853 included. OK means no Reasons.
type CSMEnforcement struct {
	OK       bool
	Reasons  []string
	Warnings []string
	// Drifted: the live ruleset lacks rules the CSM daemon reports loaded,
	// which a reload restores.
	Drifted bool
}
