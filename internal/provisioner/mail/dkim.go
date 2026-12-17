package mail

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// dkimSelector is the per-host selector tag baked into every
// DKIM signing record. We use one fixed selector ("phpanel") for
// every domain on the host — receivers' DKIM caches key on
// (selector, domain), so we don't need a unique selector per
// domain. Bumping the selector (e.g. "phpanel2") is the canonical
// way to rotate keys.
const dkimSelector = "phpanel"

// ensureDKIMForDomains generates a 2048-bit RSA key for every
// mail-bearing domain in tenant that doesn't already have one,
// then rewrites rspamd's signing key map so the signer picks up new
// domains on the next reload.
func (p *Provisioner) ensureDKIMForDomains(domains []string) (bool, error) {
	changed := false
	for _, d := range domains {
		generated, err := p.generateDKIMKey(d)
		if err != nil {
			return false, fmt.Errorf("dkim %s: %w", d, err)
		}
		changed = changed || generated
	}
	tablesChanged, err := p.rebuildDKIMTables()
	if err != nil {
		return false, err
	}
	return changed || tablesChanged, nil
}

// generateDKIMKey writes a private key to
// <dataDir>/dkim/<domain>/<selector>.private and the matching
// DNS record to <selector>.txt. Idempotent: if the key already
// exists we leave it alone.
func (p *Provisioner) generateDKIMKey(domain string) (bool, error) {
	dir := filepath.Join(p.dataDir, "dkim", domain)
	keyPath := filepath.Join(dir, dkimSelector+".private")
	dnsPath := filepath.Join(dir, dkimSelector+".txt")
	if _, err := os.Stat(keyPath); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return false, err
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return false, fmt.Errorf("rsa gen: %w", err)
	}
	priv := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if _, err := atomicWriteFile(keyPath, priv, 0600); err != nil {
		return false, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return false, fmt.Errorf("marshal pubkey: %w", err)
	}
	dnsRecord := fmt.Sprintf("v=DKIM1; k=rsa; p=%s",
		base64.StdEncoding.EncodeToString(pub))
	if _, err := atomicWriteFile(dnsPath, []byte(dnsRecord+"\n"), 0644); err != nil {
		return false, err
	}
	// rebuildDKIMTables, which runs next, hands the new key to the
	// signer's group.
	return true, nil
}

// DKIMRecord is the public DKIM TXT-record value the panel can
// embed in the domain's DNS zone. Empty when no key has been
// generated for the domain yet.
func (p *Provisioner) DKIMRecord(domain string) (selector, value string, ok bool, err error) {
	dnsPath := filepath.Join(p.dataDir, "dkim", domain, dkimSelector+".txt")
	body, err := os.ReadFile(dnsPath) // #nosec G304 -- dnsPath is rooted at the agent's mail data dir; domain comes from the tenant's verified zone
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	return dkimSelector, strings.TrimSpace(string(body)), true, nil
}

// dkimSigningKeyMap is rspamd's dkim_signing path_map under <dataDir>/dkim:
// one "<domain> <key path>" row per domain it may sign. The underscore
// keeps it apart from the per-domain key directories.
const dkimSigningKeyMap = "signing_keys"

// rebuildDKIMTables rewrites rspamd's signing key map for every domain under
// <dataDir>/dkim with a mailbox or forwarder and a current sender grant.
// Retained mailboxes alone cannot authorize a signature. Inactive domains
// keep their keys on disk for a re-add but sign nothing. rspamd
// re-reads the map on reload. Each listed key is handed to the signer's
// group again, so drifted ownership converges. The caller rebuilds the
// aggregate maps first.
func (p *Provisioner) rebuildDKIMTables() (bool, error) {
	dkimRoot := filepath.Join(p.dataDir, "dkim")
	entries, err := os.ReadDir(dkimRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	hosted, err := p.aggregateMailDomains()
	if err != nil {
		return false, err
	}

	authorized, err := readSenderDomains(p.dataDir, "")
	if err != nil {
		return false, err
	}
	domains := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, ok := authorized[e.Name()]; !ok {
			continue
		}
		if _, ok := hosted[e.Name()]; !ok {
			continue
		}
		// Only domains we successfully generated a key for. A
		// half-rolled-back key dir without a .private file would
		// otherwise make rspamd fail to sign for the domain.
		key := filepath.Join(dkimRoot, e.Name(), dkimSelector+".private")
		if _, err := os.Stat(key); err == nil {
			domains = append(domains, e.Name())
		}
	}
	sort.Strings(domains)

	access, err := lookupDKIMKeyAccess()
	if err != nil {
		return false, err
	}
	accessChanged := false
	var keyMap strings.Builder
	for _, d := range domains {
		dir := filepath.Join(dkimRoot, d)
		key := filepath.Join(dir, dkimSelector+".private")
		if access != nil {
			dirChanged, err := access.apply(dir, true)
			if err != nil {
				return false, err
			}
			keyChanged, err := access.apply(key, false)
			if err != nil {
				return false, err
			}
			accessChanged = accessChanged || dirChanged || keyChanged
		}
		fmt.Fprintf(&keyMap, "%s\t%s\n", d, key)
	}
	mapChanged, err := atomicWriteFile(filepath.Join(dkimRoot, dkimSigningKeyMap), []byte(keyMap.String()), 0644)
	if err != nil {
		return false, err
	}
	return mapChanged || accessChanged, nil
}

// dkimKeyAccess is the ownership signing keys carry: the opendkim user (an
// older agent's OpenDKIM signs with them after a rollback) and the rspamd
// group, which signs now. Nothing else may read them.
type dkimKeyAccess struct {
	uid, gid int
}

// lookupDKIMKeyAccess resolves the key owner and the signer group. Without
// the rspamd group, as on a host where rspamd is not installed, there is no
// signer to hand the keys to: they keep their current ownership and the
// rspamd reload reports the missing service. Without the opendkim user,
// root owns them.
func lookupDKIMKeyAccess() (*dkimKeyAccess, error) {
	group, err := user.LookupGroup(dkimSignerGroup)
	if err != nil {
		var unknown user.UnknownGroupError
		if errors.As(err, &unknown) {
			return nil, nil
		}
		return nil, fmt.Errorf("look up group %s: %w", dkimSignerGroup, err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return nil, fmt.Errorf("group %s gid %q: %w", dkimSignerGroup, group.Gid, err)
	}
	access := &dkimKeyAccess{gid: gid}
	owner, err := user.Lookup(dkimKeyOwner)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return access, nil
		}
		return nil, fmt.Errorf("look up user %s: %w", dkimKeyOwner, err)
	}
	if access.uid, err = strconv.Atoi(owner.Uid); err != nil {
		return nil, fmt.Errorf("user %s uid %q: %w", dkimKeyOwner, owner.Uid, err)
	}
	return access, nil
}

const (
	dkimKeyOwner    = "opendkim"
	dkimSignerGroup = "_rspamd"
)

// apply sets ownership and mode on a key directory (0750) or key (0640)
// through a descriptor opened without following a link: the opendkim user
// owns the directory and could swap an entry for a link to a file root would
// otherwise change.
func (a *dkimKeyAccess) apply(path string, dir bool) (bool, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	mode := os.FileMode(0o640)
	if dir {
		flags |= syscall.O_DIRECTORY
		mode = 0o750
	}
	f, err := os.OpenFile(path, flags, 0) // #nosec G304 -- path is a key below the agent's dkim directory
	if err != nil {
		return false, fmt.Errorf("open dkim key path %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat dkim key path %s: %w", path, err)
	}
	if info.IsDir() != dir || (!dir && !info.Mode().IsRegular()) {
		return false, fmt.Errorf("dkim key path %s has an unexpected file type", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("stat dkim key path %s: no ownership data", path)
	}
	changed := false
	if int(st.Uid) != a.uid || int(st.Gid) != a.gid {
		if err := f.Chown(a.uid, a.gid); err != nil {
			return false, fmt.Errorf("chown dkim key path %s: %w", path, err)
		}
		changed = true
	}
	if info.Mode().Perm() != mode {
		if err := f.Chmod(mode); err != nil {
			return false, fmt.Errorf("chmod dkim key path %s: %w", path, err)
		}
		changed = true
	}
	return changed, nil
}

// aggregateMailDomains returns the domains of every address in the aggregate
// mailbox and alias maps: the mail-bearing domains of all tenants on the node.
// Both maps must have been rebuilt successfully, including empty maps.
func (p *Provisioner) aggregateMailDomains() (map[string]struct{}, error) {
	domains := make(map[string]struct{})
	for _, name := range []string{"mailboxes", "aliases"} {
		path := filepath.Join(p.dataDir, name)
		body, err := os.ReadFile(path) // #nosec G304 -- aggregate map under the agent's mail data dir
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		for i, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			if len(fields) != 2 {
				return nil, fmt.Errorf("invalid %s map row %d", name, i+1)
			}
			var domain string
			if name == "mailboxes" {
				_, domain, _, err = parseMailboxAddress(fields[0])
			} else {
				_, domain, err = parseForwarderSource(fields[0])
			}
			if err != nil {
				return nil, fmt.Errorf("invalid %s map source on row %d", name, i+1)
			}
			domains[domain] = struct{}{}
		}
	}
	return domains, nil
}

// mailBearingDomains includes remote domains for signing. The mail plan
// supplies the validated, canonical mailbox and forwarder sources.
func mailBearingDomains(recipients []string) []string {
	wanted := make(map[string]struct{})
	for _, address := range recipients {
		_, domain, _ := strings.Cut(address, "@")
		wanted[domain] = struct{}{}
	}
	out := make([]string, 0, len(wanted))
	for d := range wanted {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
