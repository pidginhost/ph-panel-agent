// Package listener wires the agent DAV daemon: TLS listener,
// HTTP Basic authentication against Dovecot, HMAC-cached credentials,
// and per-request tenant context stamping.
package listener

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/pidginhost/ph-panel-agent/internal/dav/backend"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// IMAPVerifier is the seam the auth middleware uses to confirm a
// mailbox password. Production wires a Dovecot-backed verifier;
// tests inject a stub. Verify returns nil on success and a
// descriptive (but password-free) error otherwise.
type IMAPVerifier interface {
	Verify(ctx context.Context, username, password string) error
}

// IdentityResolver returns the owning tenant identity for a mailbox
// address, and the mailbox's credential version, which changes whenever its
// password does. Production wires StateMailboxResolver; tests inject a stub.
type IdentityResolver interface {
	ResolveMailboxIdentity(ctx context.Context, mailbox string) (id state.TenantIdentity, credentialVersion string, err error)
}

var (
	ErrMailboxIdentityNotFound  = errors.New("dav/listener: mailbox identity not found")
	ErrMailboxIdentityAmbiguous = errors.New("dav/listener: mailbox identity is ambiguous")
	ErrMailboxIdentityInvalid   = errors.New("dav/listener: mailbox identity is invalid")
)

const (
	maxAuthorizationHeaderBytes = 8192
	maxMailboxAddressBytes      = 320
)

// StateMailboxResolver resolves a Basic-auth mailbox address through
// the desired-state cache, then loads the tenant's persisted Unix
// identity. The returned TenantIdentity uses Username as the
// canonical mailbox address because the DAV URL namespace is per
// mailbox; TenantID/HomeDir/UID/GID remain the owning tenant's
// identity.
type StateMailboxResolver struct {
	store            *state.Store
	passwdPath       string
	passwdMu         sync.Mutex
	passwdInfo       os.FileInfo
	passwdGeneration uint64
}

func NewStateMailboxResolver(store *state.Store) *StateMailboxResolver {
	return &StateMailboxResolver{store: store, passwdPath: "/etc/phpanel/mail/passwd"} // #nosec G101 -- fixed credential file pathname, not a credential
}

// Credential versions track both desired passwords and the published passwd
// file. A failed apply can persist intent before publishing credentials.
func (r *StateMailboxResolver) ResolveMailboxIdentity(ctx context.Context, mailbox string) (state.TenantIdentity, string, error) {
	if err := ctx.Err(); err != nil {
		return state.TenantIdentity{}, "", err
	}
	if r == nil || r.store == nil {
		return state.TenantIdentity{}, "", fmt.Errorf("%w: state store is nil", ErrMailboxIdentityInvalid)
	}
	canonical, err := canonicalMailbox(mailbox)
	if err != nil {
		return state.TenantIdentity{}, "", err
	}
	desired, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return state.TenantIdentity{}, "", fmt.Errorf("dav/listener: load desired state: %w", err)
	}
	if desired == nil {
		return state.TenantIdentity{}, "", ErrMailboxIdentityNotFound
	}

	var tenantID, tenantUsername, version string
	for _, tenant := range desired.GetTenants() {
		if !strings.EqualFold(strings.TrimSpace(tenant.GetStatus()), "active") {
			continue
		}
		for _, email := range tenant.GetEmails() {
			address, err := canonicalMailbox(email.GetAddress())
			if err != nil || address != canonical {
				continue
			}
			if tenantID != "" {
				return state.TenantIdentity{}, "", ErrMailboxIdentityAmbiguous
			}
			tenantID = tenant.GetId()
			tenantUsername = tenant.GetUsername()
			version = email.GetPasswordHash()
			break
		}
	}
	if tenantID == "" {
		return state.TenantIdentity{}, "", ErrMailboxIdentityNotFound
	}

	id, err := r.store.LoadTenantIdentity(tenantID, tenantUsername)
	if err != nil {
		return state.TenantIdentity{}, "", fmt.Errorf("dav/listener: load tenant identity for mailbox: %w", err)
	}
	id.Username = canonical
	generation, err := r.appliedCredentialGeneration()
	if err != nil {
		return state.TenantIdentity{}, "", err
	}
	return id, strconv.FormatUint(generation, 10) + ":" + version, nil
}

// Only metadata is read. The provisioner publishes the aggregate by rename;
// inode identity detects replacements even with equal timestamps and sizes.
func (r *StateMailboxResolver) appliedCredentialGeneration() (uint64, error) {
	r.passwdMu.Lock()
	defer r.passwdMu.Unlock()
	info, err := os.Stat(r.passwdPath) // #nosec G703 -- pathname is fixed by the constructor and cannot be set by requests
	if err != nil {
		return 0, fmt.Errorf("dav/listener: stat applied credentials: %w", err)
	}
	if !info.Mode().IsRegular() {
		return 0, errors.New("dav/listener: applied credentials are not a regular file")
	}
	if r.passwdInfo == nil || !os.SameFile(r.passwdInfo, info) ||
		!r.passwdInfo.ModTime().Equal(info.ModTime()) || r.passwdInfo.Size() != info.Size() {
		r.passwdGeneration++
		r.passwdInfo = info
	}
	return r.passwdGeneration, nil
}

// CredentialCache is the HMAC-keyed credential cache used to skip
// repeated Dovecot probes when the same client hammers the listener.
// Construct with NewCredentialCache.
type CredentialCache struct {
	mu          sync.Mutex
	entries     map[string]cachedAuth
	idleTTL     time.Duration
	absoluteTTL time.Duration
	key         []byte
	now         func() time.Time
}

type cachedAuth struct {
	id         state.TenantIdentity
	userTag    string
	verifiedAt time.Time
	lastUsedAt time.Time
}

// NewCredentialCache returns a cache keyed by HMAC-SHA256 of the
// password under a HKDF-derived secret. Pass the agent's encryption
// key bytes; the cache derives a DAV-specific subkey so the cache
// never holds raw passwords.
func NewCredentialCache(agentSecret []byte, idleTTL, absoluteTTL time.Duration) (*CredentialCache, error) {
	if len(agentSecret) < 32 {
		return nil, errors.New("dav/listener: agent secret must be at least 32 bytes")
	}
	hk := hkdf.New(sha256.New, agentSecret, []byte("phpanel-agent-dav-cache-v1"), nil)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hk, key); err != nil {
		return nil, fmt.Errorf("dav/listener: derive cache key: %w", err)
	}
	return &CredentialCache{
		entries:     map[string]cachedAuth{},
		idleTTL:     idleTTL,
		absoluteTTL: absoluteTTL,
		key:         key,
		now:         time.Now,
	}, nil
}

// Lookup returns the cached identity if (username, password) was
// verified under the same credential version and is still within the
// idle/absolute TTL window. The lookup advances the lastUsedAt timestamp
// on hit.
func (c *CredentialCache) Lookup(username, password, version string) (state.TenantIdentity, bool) {
	if c == nil {
		return state.TenantIdentity{}, false
	}
	k, userTag := c.cacheKeyParts(username, password, version)
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[k]
	if !ok {
		return state.TenantIdentity{}, false
	}
	if !hmac.Equal([]byte(entry.userTag), []byte(userTag)) {
		delete(c.entries, k)
		return state.TenantIdentity{}, false
	}
	now := c.now()
	if now.Sub(entry.verifiedAt) > c.absoluteTTL || now.Sub(entry.lastUsedAt) > c.idleTTL {
		delete(c.entries, k)
		return state.TenantIdentity{}, false
	}
	entry.lastUsedAt = now
	c.entries[k] = entry
	return entry.id, true
}

// Store records a freshly verified credential under its credential
// version. It drops the username's other entries: only one password can be
// current, and entries for an old one would otherwise stay until restart.
func (c *CredentialCache) Store(username, password, version string, id state.TenantIdentity) {
	if c == nil {
		return
	}
	k, userTag := c.cacheKeyParts(username, password, version)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for other, entry := range c.entries {
		if other != k && hmac.Equal([]byte(entry.userTag), []byte(userTag)) {
			delete(c.entries, other)
		}
	}
	c.entries[k] = cachedAuth{id: id, userTag: userTag, verifiedAt: now, lastUsedAt: now}
}

// Forget drops every entry for the given username.
func (c *CredentialCache) Forget(username string) {
	if c == nil {
		return
	}
	userTag := c.userTag(username)
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, entry := range c.entries {
		if hmac.Equal([]byte(entry.userTag), []byte(userTag)) {
			delete(c.entries, k)
		}
	}
}

func (c *CredentialCache) cacheKey(username, password, version string) string {
	k, _ := c.cacheKeyParts(username, password, version)
	return k
}

func (c *CredentialCache) cacheKeyParts(username, password, version string) (credentialTag, userTag string) {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte("credential"))
	mac.Write([]byte{0})
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(username))))
	mac.Write([]byte{0})
	// Length-prefix the password so no password/version pair can collide
	// with another split of the same bytes.
	mac.Write([]byte(strconv.Itoa(len(password))))
	mac.Write([]byte{0})
	mac.Write([]byte(password))
	mac.Write([]byte{0})
	mac.Write([]byte(version))
	credentialTag = hex.EncodeToString(mac.Sum(nil))
	return credentialTag, c.userTag(username)
}

func (c *CredentialCache) userTag(username string) string {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte("user"))
	mac.Write([]byte{0})
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(username))))
	return hex.EncodeToString(mac.Sum(nil))
}

// AuthOptions customises the HTTP Basic bridge. Zero-value options
// are production-safe.
type AuthOptions struct {
	RateLimiter *AuthRateLimiter
}

const (
	// maxFailedMailboxesPerAddress is how many different mailboxes may be
	// refused for one address within the window before it is locked.
	maxFailedMailboxesPerAddress = 20
	// knownMailboxTTL is how long an address stays trusted for a mailbox it
	// logged in to.
	knownMailboxTTL = 30 * 24 * time.Hour
	// maxAuthAttempts bounds the attempts kept in memory.
	maxAuthAttempts = 1 << 16
	// evictionSample is how many of them compete to make room for a new one.
	evictionSample = 64
)

// loginResult is the outcome of one password check.
type loginResult int

const (
	// loginFailed is a check without a verdict, such as an outage of the
	// auth service. It must not lock out the address of the webmail panel.
	loginFailed loginResult = iota
	loginRejected
	loginAccepted
)

// AuthRateLimiter limits failed logins per address and mailbox, and per
// address over all mailboxes, so one address cannot try a password on every
// mailbox. The webmail panel sends the logins of all its users from one
// address. A mailbox that logged in from an address before therefore neither
// counts against that address nor is refused when the address is locked.
//
// Running checks count as failures until they are settled, so parallel
// guesses cannot pass the limits. A login that only running checks stand in
// the way of waits for them, because they may well succeed.
type AuthRateLimiter struct {
	mu          sync.Mutex
	attempts    map[string]*authAttempt
	idle        list.List // least recently used successful mailbox keys first
	unlocked    list.List // other finished checks
	locked      list.List // oldest lock first
	maxFailures int
	window      time.Duration
	lockout     time.Duration
	now         func() time.Time
	lastSweep   time.Time
}

// authAttempt counts the failures of one address and mailbox, or, under the
// empty mailbox, the mailboxes refused for one address.
type authAttempt struct {
	failures      int
	windowStarted time.Time
	lockedUntil   time.Time
	succeededAt   time.Time
	// The address window can start at a different time from this pair's.
	chargedWindow time.Time
	running       int
	queue         *list.List
	element       *list.Element
	// settled is closed when a running check ends; nil without waiters.
	settled chan struct{}
}

func NewAuthRateLimiter(maxFailures int, window, lockout time.Duration) *AuthRateLimiter {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if window <= 0 {
		window = time.Minute
	}
	if lockout <= 0 {
		lockout = time.Minute
	}
	return &AuthRateLimiter{
		attempts:    map[string]*authAttempt{},
		maxFailures: maxFailures,
		window:      window,
		lockout:     lockout,
		now:         time.Now,
	}
}

// reserve admits one password check and counts it as running. The caller must
// call settle once with the result. It reports false when the mailbox or the
// address is locked, or when ctx ends first.
func (l *AuthRateLimiter) reserve(ctx context.Context, remoteIP, username string) (settle func(loginResult), ok bool) {
	pairKey, addressKey := l.key(remoteIP, username), l.key(remoteIP, "")
	for ctx.Err() == nil {
		l.mu.Lock()
		now := l.now()
		l.sweep(now)
		pair := l.attempt(pairKey, now)
		var address *authAttempt
		if !l.known(pair, now) {
			address = l.attempt(addressKey, now)
		}
		if pair.lockedUntil.After(now) || address != nil && address.lockedUntil.After(now) {
			l.mu.Unlock()
			return nil, false
		}
		wait := pair.full(l.maxFailures)
		if wait == nil && address != nil {
			wait = address.full(maxFailedMailboxesPerAddress)
		}
		if wait == nil {
			// Admit both keys together. A known pair needs no new keys
			// and cannot itself be evicted to make room.
			needed := 0
			if l.attempts[pairKey] == nil {
				needed++
			}
			if address != nil && l.attempts[addressKey] == nil {
				needed++
			}
			if ctx.Err() != nil || !l.makeRoom(needed, pairKey, addressKey) {
				l.mu.Unlock()
				return nil, false
			}
			pair.unqueue()
			pair.running++
			l.attempts[pairKey] = pair
			if address != nil {
				address.unqueue()
				address.running++
				l.attempts[addressKey] = address
			}
			l.mu.Unlock()
			return func(result loginResult) { l.settle(pairKey, addressKey, pair, address, result) }, true
		}
		l.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
		}
	}
	return nil, false
}

// settle ends a running check. address is nil for a mailbox that logged in
// from there before.
func (l *AuthRateLimiter) settle(pairKey, addressKey string, pair, address *authAttempt, result loginResult) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.roll(pair, now)
	pair.release()
	if address != nil {
		l.roll(address, now)
		address.release()
	}
	if result == loginAccepted {
		pair.failures = 0
		pair.lockedUntil, pair.succeededAt = time.Time{}, now
	} else {
		l.fail(pair, l.maxFailures, now)
	}
	if result == loginRejected && address != nil && !l.known(pair, now) &&
		(address.failures == 0 || !pair.chargedWindow.Equal(address.windowStarted)) {
		l.fail(address, maxFailedMailboxesPerAddress, now)
		pair.chargedWindow = address.windowStarted
	}
	l.queueFinished(pairKey, pair, now)
	if address != nil {
		l.queueFinished(addressKey, address, now)
	}
}

// full returns a channel to wait on when the running checks could use up the
// limit, or nil.
func (a *authAttempt) full(limit int) <-chan struct{} {
	if a.running == 0 || a.failures+a.running < limit {
		return nil
	}
	if a.settled == nil {
		a.settled = make(chan struct{})
	}
	return a.settled
}

func (a *authAttempt) release() {
	a.running--
	if a.settled != nil {
		close(a.settled)
		a.settled = nil
	}
}

func (l *AuthRateLimiter) known(pair *authAttempt, now time.Time) bool {
	return !pair.succeededAt.IsZero() && now.Sub(pair.succeededAt) <= knownMailboxTTL
}

func (l *AuthRateLimiter) fail(a *authAttempt, limit int, now time.Time) {
	if a.failures == 0 {
		a.windowStarted = now
	}
	a.failures++
	if a.failures >= limit {
		a.lockedUntil = now.Add(l.lockout)
	}
}

// roll starts a new window when the last one is over.
func (l *AuthRateLimiter) roll(a *authAttempt, now time.Time) {
	if now.Sub(a.windowStarted) >= l.window || (!a.lockedUntil.IsZero() && !a.lockedUntil.After(now)) {
		a.failures = 0
		if !a.lockedUntil.After(now) {
			a.lockedUntil = time.Time{}
		}
	}
}

// attempt returns the entry for key, or a new one that is not stored yet.
func (l *AuthRateLimiter) attempt(key string, now time.Time) *authAttempt {
	a := l.attempts[key]
	if a == nil {
		a = &authAttempt{}
	}
	l.roll(a, now)
	return a
}

// makeRoom drops old login history first, then other finished entries:
// clients choose the keys, and failed logins from many addresses must not lock
// everyone else out. It never drops a running check, whose verdict must reach
// the next reservation, or the entries in keep.
func (l *AuthRateLimiter) makeRoom(needed int, keep ...string) bool {
	excess := len(l.attempts) + needed - maxAuthAttempts
	if excess <= 0 {
		return true
	}
	// Select both victims before dropping either. If all other entries
	// are running, a refused reservation must leave the counters intact.
	victims := make([]string, 0, excess)
	for _, queue := range []*list.List{&l.idle, &l.unlocked, &l.locked} {
		for len(victims) < excess {
			key, ok := l.leastUseful(queue, keep, victims)
			if !ok {
				break
			}
			victims = append(victims, key)
		}
	}
	if len(victims) != excess {
		return false
	}
	for _, key := range victims {
		l.attempts[key].unqueue()
		delete(l.attempts, key)
	}
	return true
}

// Sample only within the unlocked queue to prefer low failure counts.
// Idle history and locks are already ordered. Running checks are never
// queued, so the work under the mutex is bounded even at capacity.
func (l *AuthRateLimiter) leastUseful(queue *list.List, keep, victims []string) (string, bool) {
	var key string
	var least *authAttempt
	seen := 0
	for e := queue.Front(); e != nil; e = e.Next() {
		k := e.Value.(string)
		if slices.Contains(keep, k) || slices.Contains(victims, k) {
			continue
		}
		a := l.attempts[k]
		if least == nil || a.failures < least.failures {
			key, least = k, a
		}
		if seen++; queue != &l.unlocked || least.failures == 0 || seen == evictionSample {
			break
		}
	}
	return key, least != nil
}

func (a *authAttempt) unqueue() {
	if a.queue != nil {
		a.queue.Remove(a.element)
		a.queue, a.element = nil, nil
	}
}

func (l *AuthRateLimiter) inactive(a *authAttempt, now time.Time) bool {
	return a.running == 0 && a.failures == 0 && !a.lockedUntil.After(now) && now.Sub(a.chargedWindow) >= l.window
}

// A fixed lockout puts locks in expiry order. A cache hit must not
// move an existing lock behind newer ones.
func (l *AuthRateLimiter) queueFinished(key string, a *authAttempt, now time.Time) {
	if a.running != 0 {
		return
	}
	queue := &l.unlocked
	if a.lockedUntil.After(now) {
		queue = &l.locked
	} else if l.known(a, now) && l.inactive(a, now) {
		queue = &l.idle
	}
	if a.queue != queue {
		a.unqueue()
		a.queue = queue
		a.element = queue.PushBack(key)
	}
}

// sweep only removes inactive entries. Running checks must settle against
// the same counters that the next reservation will see.
func (l *AuthRateLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.window {
		return
	}
	l.lastSweep = now
	for key, a := range l.attempts {
		l.roll(a, now)
		if !l.known(a, now) && l.inactive(a, now) {
			a.unqueue()
			delete(l.attempts, key)
			continue
		}
		l.queueFinished(key, a, now)
	}
}

// A cache hit can be this mailbox's first login through the webmail
// address. Refresh trust without clearing failures of other credentials.
func (l *AuthRateLimiter) cachedLogin(remoteIP, username string) {
	key, addressKey := l.key(remoteIP, username), l.key(remoteIP, "")
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweep(now)
	if l.attempts[key] == nil && !l.makeRoom(1, key, addressKey) {
		return
	}
	a := l.attempt(key, now)
	if a.queue == &l.idle {
		a.unqueue()
	}
	a.succeededAt = now
	l.attempts[key] = a
	l.queueFinished(key, a, now)
}

// key treats an IPv6 /64 as one address: a subscriber can use all of it.
func (l *AuthRateLimiter) key(remoteIP, username string) string {
	remoteIP = strings.TrimSpace(remoteIP)
	if addr, err := netip.ParseAddr(remoteIP); err == nil {
		addr = addr.Unmap()
		remoteIP = addr.String()
		if addr.Is6() {
			remoteIP = netip.PrefixFrom(addr.WithZone(""), 64).Masked().String()
		}
	}
	return remoteIP + "\x00" + strings.ToLower(strings.TrimSpace(username))
}

// AuthMiddleware returns an http.Handler that parses HTTP Basic
// credentials, verifies them through the supplied IMAPVerifier (or
// the cache when warm), looks up the TenantIdentity, and stamps it
// onto the request context before invoking next.
//
// On any failure the middleware emits a redacted 401 + WWW-Authenticate.
// The handler never logs the password or the Authorization header.
func AuthMiddleware(verifier IMAPVerifier, identity IdentityResolver, cache *CredentialCache, next http.Handler) http.Handler {
	return AuthMiddlewareWithOptions(verifier, identity, cache, next, AuthOptions{
		RateLimiter: NewAuthRateLimiter(5, time.Minute, time.Minute),
	})
}

func AuthMiddlewareWithOptions(verifier IMAPVerifier, identity IdentityResolver, cache *CredentialCache, next http.Handler, opts AuthOptions) http.Handler {
	if verifier == nil || identity == nil || next == nil {
		panic("dav/listener: AuthMiddleware needs verifier + identity resolver + next handler")
	}
	if opts.RateLimiter == nil {
		opts.RateLimiter = NewAuthRateLimiter(5, time.Minute, time.Minute)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := parseBasic(r.Header.Get("Authorization"))
		if !ok {
			writeUnauthorized(w)
			return
		}
		mailbox, err := canonicalMailbox(username)
		if err != nil || password == "" {
			writeUnauthorized(w)
			return
		}
		remoteIP := requestRemoteIP(r)
		id, version, identityErr := identity.ResolveMailboxIdentity(r.Context(), mailbox)
		if identityErr == nil {
			if cached, ok := cache.Lookup(mailbox, password, version); ok && cachedIdentityMatches(cached, id) {
				opts.RateLimiter.cachedLogin(remoteIP, mailbox)
				next.ServeHTTP(w, r.WithContext(backend.ContextWithAuth(r.Context(), id)))
				return
			}
		}
		settle, ok := opts.RateLimiter.reserve(r.Context(), remoteIP, mailbox)
		if !ok {
			writeUnauthorized(w)
			return
		}
		// Waiting for admission and Dovecot can span a mailbox reassignment
		// or credential change. Only a current verdict establishes trust.
		current, ok := func() (state.TenantIdentity, bool) {
			result := loginFailed
			defer func() { settle(result) }()
			verdict := checkLogin(r.Context(), verifier, mailbox, password, identityErr)
			if verdict != loginAccepted {
				result = verdict
				return state.TenantIdentity{}, false
			}
			current, currentVersion, err := identity.ResolveMailboxIdentity(r.Context(), mailbox)
			if r.Context().Err() != nil || err != nil || currentVersion != version || !cachedIdentityMatches(id, current) {
				return state.TenantIdentity{}, false
			}
			result = loginAccepted
			return current, true
		}()
		if !ok {
			writeUnauthorized(w)
			return
		}
		cache.Store(mailbox, password, version, current)
		next.ServeHTTP(w, r.WithContext(backend.ContextWithAuth(r.Context(), current)))
	})
}

// checkLogin verifies the password even after disconnection. Dovecot
// delays only refusals, so a client that hangs up early has learned its guess
// was wrong: the check outlives the request, and the verdict always counts.
func checkLogin(ctx context.Context, verifier IMAPVerifier, mailbox, password string, identityErr error) loginResult {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dovecotAuthTimeout)
	defer cancel()
	err := verifier.Verify(ctx, mailbox, password)
	switch {
	case err == nil && identityErr == nil:
		return loginAccepted
	case errors.Is(err, ErrCredentialsRejected), err == nil && errors.Is(identityErr, ErrMailboxIdentityNotFound):
		return loginRejected
	}
	return loginFailed
}

func parseBasic(header string) (username, password string, ok bool) {
	if len(header) > maxAuthorizationHeaderBytes {
		return "", "", false
	}
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return "", "", false
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func canonicalMailbox(mailbox string) (string, error) {
	address := strings.ToLower(strings.TrimSpace(mailbox))
	if address == "" {
		return "", fmt.Errorf("%w: mailbox is empty", ErrMailboxIdentityInvalid)
	}
	if len(address) > maxMailboxAddressBytes {
		return "", fmt.Errorf("%w: mailbox is too long", ErrMailboxIdentityInvalid)
	}
	if strings.Count(address, "@") != 1 {
		return "", fmt.Errorf("%w: mailbox must be a full address", ErrMailboxIdentityInvalid)
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok || local == "" || domain == "" {
		return "", fmt.Errorf("%w: mailbox must be a full address", ErrMailboxIdentityInvalid)
	}
	if local != strings.TrimSpace(local) || domain != strings.TrimSpace(domain) {
		return "", fmt.Errorf("%w: mailbox contains whitespace", ErrMailboxIdentityInvalid)
	}
	if strings.ContainsAny(address, "\x00\r\n\t /\\") {
		return "", fmt.Errorf("%w: mailbox contains unsafe characters", ErrMailboxIdentityInvalid)
	}
	return address, nil
}

func cachedIdentityMatches(cached, current state.TenantIdentity) bool {
	return cached.TenantID == current.TenantID &&
		strings.EqualFold(strings.TrimSpace(cached.Username), strings.TrimSpace(current.Username))
}

func requestRemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="phpanel mail"`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}
