// Package maildirunblock implements the one-shot operator command that
// resolves leftover per-mailbox Maildir.migrating trees without overwriting
// live mail.
package maildirunblock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

const (
	defaultAuditPath  = "/var/log/phpanel-agent/maildir-unblock.log"
	defaultConfigPath = "/etc/phpanel/agent.yaml"

	exitOK            = 0
	exitValidationErr = 1
	exitRuntimeErr    = 2

	externalCommandTimeout = 2 * time.Minute
)

// Stages at which testHook runs.
const (
	stageCompare   = "compare"    // a live file is about to be hashed; path is that file
	stageArchive   = "archive"    // a mailbox is about to be archived; path is its mailbox home
	stageOwnDir    = "own-dir"    // a directory is about to get its owner and mode; path is that directory
	stageMergeFile = "merge-file" // a file is about to be written into a live directory; path is that directory
	stageRemove    = "remove"     // a migrating tree is about to be removed; path is its mailbox home
	stageRead      = "read"       // a regular file is open and sized, before reading it
)

// testHook, when a test sets it, runs at each stage so the test can act as
// the tenant between two steps. It is nil in production.
var testHook func(stage, path string)

func runTestHook(stage, path string) {
	if testHook != nil {
		testHook(stage, path)
	}
}

type commandRunner func(ctx context.Context, command string, args ...string) error

var (
	runExternalCommand commandRunner = runCommand
	nowUTC                           = func() time.Time { return time.Now().UTC() }
)

type runConfig struct {
	tenant      string
	mode        string
	archiveRoot string
	configPath  string
	auditPath   string
}

// Run executes the unblock-maildir-migrating command.
func Run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitValidationErr
	}
	if cfg.tenant == "" {
		fmt.Fprintln(stderr, "unblock-maildir-migrating: --tenant is required")
		return exitValidationErr
	}
	if cfg.mode != "dry-run" && cfg.mode != "apply" {
		fmt.Fprintln(stderr, `unblock-maildir-migrating: --mode must be "dry-run" or "apply"`)
		return exitValidationErr
	}
	if cfg.mode == "apply" && strings.TrimSpace(cfg.archiveRoot) == "" {
		fmt.Fprintln(stderr, "unblock-maildir-migrating: --archive-root is required in apply mode")
		return exitValidationErr
	}

	plan, err := buildPlan(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: build plan: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, cfg.tenant, cfg.mode, "build_plan", err.Error())
		return exitRuntimeErr
	}

	switch cfg.mode {
	case "dry-run":
		return runDryRun(plan, cfg, stdout, stderr)
	case "apply":
		return runApply(plan, cfg, stdout, stderr)
	}
	return exitValidationErr
}

func parseFlags(args []string, stderr io.Writer) (runConfig, error) {
	fs := flag.NewFlagSet("unblock-maildir-migrating", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "", "tenant id whose per-mailbox Maildir.migrating/ trees to merge")
	mode := fs.String("mode", "dry-run", "dry-run or apply")
	archive := fs.String("archive-root", "", "absolute destination root for migrating tree archives (required in apply mode)")
	configPath := fs.String("config", defaultConfigPath, "agent config path")
	auditPath := fs.String("audit-log", defaultAuditPath, "audit log append path")
	if err := fs.Parse(args); err != nil {
		return runConfig{}, err
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "unblock-maildir-migrating: unexpected positional arguments")
		return runConfig{}, errors.New("positional arguments")
	}
	return runConfig{
		tenant:      strings.TrimSpace(*tenant),
		mode:        strings.TrimSpace(*mode),
		archiveRoot: strings.TrimSpace(*archive),
		configPath:  *configPath,
		auditPath:   *auditPath,
	}, nil
}

// plan describes all per-mailbox work resolved from the live filesystem before
// any destructive step runs. The Phase 6 layout is:
//
//	/home/<tenant>/Maildir/<domain>/<local>/Maildir
//	/home/<tenant>/Maildir/<domain>/<local>/Maildir.migrating
type plan struct {
	tenant      string
	tenantHome  string
	uid         int
	gid         int
	mailboxes   []mailboxPlan
	archiveRoot string
}

type mailboxPlan struct {
	address       string
	domain        string
	local         string
	liveDir       string
	migratingDir  string
	mergeDirs     []relFile
	mergeFiles    []relFile
	conflicts     []relFile
	mailboxInfo   tenantfs.Info
	liveInfo      tenantfs.Info
	migratingInfo tenantfs.Info
}

type relFile struct {
	rel    string
	info   tenantfs.Info
	reason string
}

func buildPlan(cfg runConfig) (*plan, error) {
	c, err := config.Load(cfg.configPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	store, err := state.Open(c.State.Path)
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}

	identity, err := store.LoadTenantIdentity(cfg.tenant, "")
	if err != nil {
		if closeErr := store.Close(); closeErr != nil {
			return nil, fmt.Errorf("load tenant identity: %w; close state: %v", err, closeErr)
		}
		return nil, fmt.Errorf("load tenant identity: %w", err)
	}
	if err := store.Close(); err != nil {
		return nil, fmt.Errorf("close state: %w", err)
	}
	if identity.UID <= 0 || identity.GID <= 0 {
		return nil, fmt.Errorf("tenant %q identity has invalid uid/gid", cfg.tenant)
	}
	resolved, err := resolveTenantHome(identity.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant home: %w", err)
	}
	p := &plan{
		tenant:      cfg.tenant,
		tenantHome:  resolved,
		uid:         identity.UID,
		gid:         identity.GID,
		archiveRoot: cfg.archiveRoot,
	}
	if err := p.discoverMailboxPlans(); err != nil {
		return nil, err
	}
	return p, nil
}

func resolveTenantHome(home string) (string, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		return "", errors.New("tenant home dir is empty")
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("tenant home dir must be absolute (got %q)", home)
	}
	for _, r := range home {
		if unicode.IsControl(r) {
			return "", errors.New("tenant home dir contains a control character")
		}
	}
	home = filepath.Clean(home)
	if home == string(filepath.Separator) {
		return "", errors.New("tenant home dir must not be filesystem root")
	}
	resolved, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", err
	}
	if err := requireDirectoryNoSymlink(resolved, "tenant home"); err != nil {
		return "", err
	}
	return resolved, nil
}

func requireDirectoryNoSymlink(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat %s %s: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s %s must not be a symlink", label, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s %s is not a directory", label, path)
	}
	return nil
}

// Names below the tenant home: the root of every mailbox home, and the live
// and leftover Maildirs inside one. Files the tool writes carry
// copyTempPrefix until they are linked in under their own name; Dovecot
// ignores dot-files in a Maildir.
const (
	tenantMailRoot   = "Maildir"
	liveMaildir      = "Maildir"
	migratingMaildir = "Maildir.migrating"
	copyTempPrefix   = ".phpanel-unblock-"
)

// discoverMailboxPlans finds every mailbox with a leftover migrating tree and
// classifies it against the live Maildir. The tenant owns everything below
// its home, so the walk goes through internal/tenantfs descriptors: a link is
// never followed and a FIFO never blocks an open.
func (p *plan) discoverMailboxPlans() (err error) {
	home, err := tenantfs.OpenRoot(p.tenantHome)
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { err = errors.Join(err, home.Close()) }()
	mailRoot, err := home.OpenDir(tenantMailRoot)
	if err != nil {
		return fmt.Errorf("open tenant mail root %s: %w", filepath.Join(p.tenantHome, tenantMailRoot), err)
	}
	defer func() { err = errors.Join(err, mailRoot.Close()) }()
	domains, err := mailRoot.ReadDirNames()
	if err != nil {
		return fmt.Errorf("read tenant mail root %s: %w", mailRoot.Path(), err)
	}
	for _, domain := range domains {
		if err := p.discoverDomain(mailRoot, domain); err != nil {
			return err
		}
	}
	sort.Slice(p.mailboxes, func(i, j int) bool {
		return p.mailboxes[i].address < p.mailboxes[j].address
	})
	if len(p.mailboxes) == 0 {
		return fmt.Errorf("tenant %s has no per-mailbox Maildir.migrating/ trees", p.tenant)
	}
	return nil
}

func (p *plan) discoverDomain(mailRoot *tenantfs.Dir, domain string) (err error) {
	info, err := mailRoot.Lstat(domain)
	if err != nil {
		return fmt.Errorf("stat mailbox domain %s: %w", filepath.Join(mailRoot.Path(), domain), err)
	}
	if !info.IsDir() {
		return nil
	}
	domainDir, err := mailRoot.OpenDir(domain)
	if err != nil {
		return fmt.Errorf("open mailbox domain: %w", err)
	}
	defer func() { err = errors.Join(err, domainDir.Close()) }()
	locals, err := domainDir.ReadDirNames()
	if err != nil {
		return fmt.Errorf("read mailbox domain %s: %w", domainDir.Path(), err)
	}
	for _, local := range locals {
		if err := p.discoverMailbox(domainDir, domain, local); err != nil {
			return err
		}
	}
	return nil
}

func (p *plan) discoverMailbox(domainDir *tenantfs.Dir, domain, local string) (err error) {
	info, err := domainDir.Lstat(local)
	if err != nil {
		return fmt.Errorf("stat mailbox %s: %w", filepath.Join(domainDir.Path(), local), err)
	}
	if !info.IsDir() {
		return nil
	}
	mailbox, err := domainDir.OpenDir(local)
	if err != nil {
		return fmt.Errorf("open mailbox: %w", err)
	}
	defer func() { err = errors.Join(err, mailbox.Close()) }()
	migratingPath := filepath.Join(mailbox.Path(), migratingMaildir)
	migratingInfo, err := mailbox.Lstat(migratingMaildir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat migrating Maildir %s: %w", migratingPath, err)
	}
	if migratingInfo.IsSymlink() || !migratingInfo.IsDir() {
		return fmt.Errorf("migrating Maildir %s is not a safe directory", migratingPath)
	}
	if !safeAddressSegment(domain) || !safeAddressSegment(local) {
		return fmt.Errorf("migrating tree %s has invalid mailbox path", migratingPath)
	}
	live, err := mailbox.OpenDir(liveMaildir)
	if err != nil {
		return fmt.Errorf("open live Maildir %s: %w", filepath.Join(mailbox.Path(), liveMaildir), err)
	}
	defer func() { err = errors.Join(err, live.Close()) }()
	migrating, err := mailbox.OpenDir(migratingMaildir)
	if err != nil {
		return fmt.Errorf("open migrating Maildir %s: %w", migratingPath, err)
	}
	defer func() { err = errors.Join(err, migrating.Close()) }()
	mp := mailboxPlan{
		address:      strings.ToLower(local + "@" + domain),
		domain:       domain,
		local:        local,
		liveDir:      live.Path(),
		migratingDir: migrating.Path(),
	}
	mp.mailboxInfo, err = mailbox.Stat()
	if err != nil {
		return err
	}
	mp.liveInfo, err = live.Stat()
	if err != nil {
		return err
	}
	mp.migratingInfo, err = migrating.Stat()
	if err != nil {
		return err
	}
	if err := mp.classify(migrating, live, ""); err != nil {
		return err
	}
	p.mailboxes = append(p.mailboxes, mp)
	return nil
}

func safeAddressSegment(value string) bool {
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
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// classify sorts every entry of the migrating directory src against the live
// directory live, which is nil when the live side does not exist yet: missing
// there means merge, present and identical means nothing to do, and anything
// else is a conflict. prefix is src's path relative to the migrating root.
func (m *mailboxPlan) classify(src, live *tenantfs.Dir, prefix string) error {
	names, err := src.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		rel := filepath.Join(prefix, name)
		info, err := src.Lstat(name)
		if err != nil {
			return err
		}
		switch {
		case info.IsSymlink():
			m.conflicts = append(m.conflicts, relFile{rel: rel, info: info, reason: "unsupported symlink"})
		case info.IsDir():
			err = m.classifyDir(src, live, name, rel, info)
		case !info.IsRegular():
			m.conflicts = append(m.conflicts, relFile{rel: rel, info: info, reason: fmt.Sprintf("unsupported file type %s", info.Mode.Type())})
		default:
			err = m.classifyFile(src, live, name, rel, info)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *mailboxPlan) classifyDir(src, live *tenantfs.Dir, name, rel string, info tenantfs.Info) (err error) {
	liveChild, conflict, err := openLiveDir(live, name)
	if err != nil {
		return err
	}
	if conflict {
		m.conflicts = append(m.conflicts, relFile{rel: rel, info: info, reason: "live path is not a directory"})
		return nil
	}
	if liveChild == nil {
		m.mergeDirs = append(m.mergeDirs, relFile{rel: rel, info: info})
	} else {
		defer func() { err = errors.Join(err, liveChild.Close()) }()
	}
	srcChild, err := src.OpenDir(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, srcChild.Close()) }()
	return m.classify(srcChild, liveChild, rel)
}

// openLiveDir opens the live counterpart name below live. It returns nil when
// there is none, and conflict when the entry exists but is not a directory.
func openLiveDir(live *tenantfs.Dir, name string) (*tenantfs.Dir, bool, error) {
	if live == nil {
		return nil, false, nil
	}
	info, err := live.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("stat live %s: %w", filepath.Join(live.Path(), name), err)
	}
	if info.IsSymlink() || !info.IsDir() {
		return nil, true, nil
	}
	child, err := live.OpenDir(name)
	if err != nil {
		return nil, false, err
	}
	return child, false, nil
}

func (m *mailboxPlan) classifyFile(src, live *tenantfs.Dir, name, rel string, info tenantfs.Info) error {
	if live == nil {
		m.mergeFiles = append(m.mergeFiles, relFile{rel: rel, info: info})
		return nil
	}
	livePath := filepath.Join(live.Path(), name)
	liveInfo, err := live.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		m.mergeFiles = append(m.mergeFiles, relFile{rel: rel, info: info})
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat live %s: %w", livePath, err)
	}
	if liveInfo.IsSymlink() || !liveInfo.IsRegular() {
		m.conflicts = append(m.conflicts, relFile{rel: rel, info: info, reason: "live path is not a regular file"})
		return nil
	}
	runTestHook(stageCompare, livePath)
	match, err := fileEqual(src, info, live, liveInfo, name)
	if err != nil {
		return fmt.Errorf("compare %s: %w", rel, err)
	}
	if !match {
		m.conflicts = append(m.conflicts, relFile{rel: rel, info: info, reason: "live file differs"})
	}
	return nil
}

// fileEqual reports whether the file name has the same size, mode and content
// below a and b. Both sides are opened through tenantfs.OpenFile, so a link
// or FIFO swapped in after the Lstat fails the comparison instead of being
// followed or blocking the tool.
func fileEqual(a *tenantfs.Dir, ai tenantfs.Info, b *tenantfs.Dir, bi tenantfs.Info, name string) (bool, error) {
	if ai.Size != bi.Size || ai.Mode.Perm() != bi.Mode.Perm() {
		return false, nil
	}
	sa, err := sha256Entry(a, name)
	if err != nil {
		return false, err
	}
	sb, err := sha256Entry(b, name)
	if err != nil {
		return false, err
	}
	return sa == sb, nil
}

func sha256Entry(dir *tenantfs.Dir, name string) (sum string, err error) {
	f, info, err := dir.OpenFile(name)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	h := sha256.New()
	if err := readSnapshot(h, f, info); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func runDryRun(p *plan, cfg runConfig, stdout, stderr io.Writer) int {
	timestamp := nowUTC().Format("20060102T150405Z")
	archivePath := ""
	if cfg.archiveRoot != "" {
		archivePath = filepath.Join(cfg.archiveRoot, p.tenant, timestamp)
	}
	fmt.Fprintf(stdout, "tenant: %s\n", p.tenant)
	fmt.Fprintf(stdout, "tenant_home: %s\n", p.tenantHome)
	if archivePath != "" {
		fmt.Fprintf(stdout, "archive (planned): %s\n", archivePath)
	}
	for _, mp := range p.mailboxes {
		fmt.Fprintf(stdout, "mailbox: %s\n", mp.address)
		fmt.Fprintf(stdout, "  live      : %s\n", mp.liveDir)
		fmt.Fprintf(stdout, "  migrating : %s\n", mp.migratingDir)
		fmt.Fprintf(stdout, "  merge_dirs (%d):\n", len(mp.mergeDirs))
		for _, rf := range mp.mergeDirs {
			fmt.Fprintf(stdout, "    + %s\n", rf.rel)
		}
		fmt.Fprintf(stdout, "  merge_files (%d):\n", len(mp.mergeFiles))
		for _, rf := range mp.mergeFiles {
			fmt.Fprintf(stdout, "    + %s\n", rf.rel)
		}
		fmt.Fprintf(stdout, "  conflicts (%d):\n", len(mp.conflicts))
		for _, rf := range mp.conflicts {
			fmt.Fprintf(stdout, "    ! %s%s\n", rf.rel, reasonSuffix(rf.reason))
		}
	}
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, fmt.Sprintf("plan: mailboxes=%d merge_dirs=%d merge_files=%d conflicts=%d", len(p.mailboxes), p.totalMergeDirs(), p.totalMergeFiles(), p.totalConflicts())); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}
	if p.totalConflicts() > 0 {
		fmt.Fprintln(stdout, "dry-run: conflicts present; resolve manually before --mode apply")
		return exitRuntimeErr
	}
	return exitOK
}

func reasonSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}

func (p *plan) totalMergeDirs() int {
	total := 0
	for _, mp := range p.mailboxes {
		total += len(mp.mergeDirs)
	}
	return total
}

func (p *plan) totalMergeFiles() int {
	total := 0
	for _, mp := range p.mailboxes {
		total += len(mp.mergeFiles)
	}
	return total
}

func (p *plan) totalConflicts() int {
	total := 0
	for _, mp := range p.mailboxes {
		total += len(mp.conflicts)
	}
	return total
}

func runApply(p *plan, cfg runConfig, stdout, stderr io.Writer) int {
	if p.totalConflicts() > 0 {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: %d conflicts present; aborting before stopping Dovecot\n", p.totalConflicts())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "conflicts", fmt.Sprintf("%d conflicts", p.totalConflicts()))
		return exitRuntimeErr
	}
	if err := validateArchiveRoot(cfg.archiveRoot, p.tenantHome); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "archive_root", err.Error())
		return exitValidationErr
	}

	timestamp := nowUTC().Format("20060102T150405Z")
	archivePath := filepath.Join(cfg.archiveRoot, p.tenant, timestamp)
	if err := os.MkdirAll(archivePath, 0o700); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: mkdir archive: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "mkdir_archive", err.Error())
		return exitRuntimeErr
	}
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, fmt.Sprintf("archive_root=%s", archivePath)); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}
	archive, err := tenantfs.OpenRoot(archivePath)
	if err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: open archive: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "open_archive", err.Error())
		return exitRuntimeErr
	}
	defer func() {
		if err := archive.Close(); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: close archive: %s\n", err.Error())
		}
	}()
	mailboxes, err := openMailboxes(p.tenantHome, p.mailboxes)
	if err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "open_mailboxes", err.Error())
		return exitRuntimeErr
	}
	defer func() {
		if err := closeDirs(mailboxes); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: close mailboxes: %s\n", err.Error())
		}
	}()

	if err := runToolCommand("systemctl", "stop", "dovecot"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: stop dovecot: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "stop_dovecot", err.Error())
		return exitRuntimeErr
	}
	stoppedDovecot := true
	defer func() {
		if !stoppedDovecot {
			return
		}
		if err := runToolCommand("systemctl", "start", "dovecot"); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: restore dovecot after failure: %s\n", err.Error())
			recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "restore_dovecot", err.Error())
		}
	}()
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, "stopped dovecot"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}

	for i, mp := range p.mailboxes {
		if err := archiveMailbox(mailboxes[i], archive, mp); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: archive copy %s: %s\n", mp.address, err.Error())
			recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "archive_copy", err.Error())
			return exitRuntimeErr
		}
	}
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, "archived migrating trees"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}

	for i, mp := range p.mailboxes {
		if err := mergeMailbox(mailboxes[i], mp, p.uid, p.gid); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: merge %s: %s\n", mp.address, err.Error())
			recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "merge", err.Error())
			return exitRuntimeErr
		}
	}
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, fmt.Sprintf("merged mailboxes=%d dirs=%d files=%d", len(p.mailboxes), p.totalMergeDirs(), p.totalMergeFiles())); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}

	for i, mp := range p.mailboxes {
		runTestHook(stageRemove, mailboxes[i].Path())
		if err := verifyMailboxCopies(p.tenantHome, mailboxes[i], archive, mp); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: verify mailbox %s: %s\n", mp.address, err.Error())
			recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "verify_mailbox", err.Error())
			return exitRuntimeErr
		}
		if err := mailboxes[i].RemoveAll(migratingMaildir); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: remove migrating %s: %s\n", mp.address, err.Error())
			recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "remove_migrating", err.Error())
			return exitRuntimeErr
		}
	}
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, "removed migrating trees"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}

	if err := runToolCommand("systemctl", "start", "dovecot"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: start dovecot: %s\n", err.Error())
		recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "start_dovecot", err.Error())
		return exitRuntimeErr
	}
	stoppedDovecot = false
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, "started dovecot"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}

	for _, mp := range p.mailboxes {
		if err := runToolCommand("doveadm", "force-resync", "-u", mp.address, "*"); err != nil {
			fmt.Fprintf(stderr, "unblock-maildir-migrating: force-resync %s: %s\n", mp.address, err.Error())
			recordAuditFailure(stderr, cfg.auditPath, p.tenant, cfg.mode, "force_resync", err.Error())
			return exitRuntimeErr
		}
	}
	if err := auditOK(cfg.auditPath, p.tenant, cfg.mode, "force-resynced mailboxes"); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
		return exitRuntimeErr
	}

	rollback := fmt.Sprintf("rsync -aHAX --numeric-ids %s/ %s/", shellQuote(archivePath), shellQuote(filepath.Join(p.tenantHome, "Maildir")))
	fmt.Fprintf(stdout, "applied tenant=%s archive=%s\n", p.tenant, archivePath)
	fmt.Fprintf(stdout, "rollback command (if needed):\n  %s\n", rollback)
	return exitOK
}

func validateArchiveRoot(archiveRoot, tenantHome string) error {
	if strings.TrimSpace(archiveRoot) == "" {
		return errors.New("--archive-root is required in apply mode")
	}
	if !filepath.IsAbs(archiveRoot) {
		return fmt.Errorf("--archive-root must be absolute (got %q)", archiveRoot)
	}
	cleanArchive := filepath.Clean(archiveRoot)
	if isUnder(cleanArchive, tenantHome) {
		return fmt.Errorf("--archive-root must live outside tenant home %s", tenantHome)
	}
	resolvedArchive, err := resolveExistingPrefix(cleanArchive)
	if err != nil {
		return fmt.Errorf("resolve --archive-root: %w", err)
	}
	resolvedTenant, err := filepath.EvalSymlinks(tenantHome)
	if err != nil {
		return fmt.Errorf("resolve tenant home: %w", err)
	}
	if isUnder(resolvedArchive, resolvedTenant) {
		return fmt.Errorf("--archive-root must not resolve inside tenant home %s", tenantHome)
	}
	return nil
}

func resolveExistingPrefix(path string) (string, error) {
	path = filepath.Clean(path)
	suffix := ""
	for {
		if _, err := os.Lstat(path); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(path)
			if evalErr != nil {
				return "", evalErr
			}
			if suffix == "" {
				return resolved, nil
			}
			return filepath.Join(resolved, suffix), nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", fmt.Errorf("no existing parent for %s", path)
		}
		if suffix == "" {
			suffix = filepath.Base(path)
		} else {
			suffix = filepath.Join(filepath.Base(path), suffix)
		}
		path = parent
	}
}

// openMailboxes opens the mailbox home of every planned mailbox from the
// tenant home, one entry at a time. Apply works on these descriptors from
// archive to removal, so a mailbox directory the tenant renames or replaces
// mid-run cannot redirect any step.
func openMailboxes(tenantHome string, plans []mailboxPlan) (_ []*tenantfs.Dir, err error) {
	home, err := tenantfs.OpenRoot(tenantHome)
	if err != nil {
		return nil, fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { err = errors.Join(err, home.Close()) }()
	dirs := make([]*tenantfs.Dir, 0, len(plans))
	for _, mp := range plans {
		dir, err := home.OpenPath(tenantMailRoot, mp.domain, mp.local)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("open mailbox %s: %w", mp.address, err), closeDirs(dirs))
		}
		dirs = append(dirs, dir)
	}
	return dirs, nil
}

func closeDirs(dirs []*tenantfs.Dir) error {
	errs := make([]error, 0, len(dirs))
	for _, dir := range dirs {
		errs = append(errs, dir.Close())
	}
	return errors.Join(errs...)
}

// openPlannedDir refuses a replacement directory as well as links and special
// files. Holding its parent alone does not pin the entry below that parent.
func openPlannedDir(parent *tenantfs.Dir, name string, want tenantfs.Info) (*tenantfs.Dir, error) {
	dir, err := parent.OpenDir(name)
	if err != nil {
		return nil, err
	}
	got, err := dir.Stat()
	if err == nil && !tenantfs.SameFile(got, want) {
		err = fmt.Errorf("directory %s changed since planning", dir.Path())
	}
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return dir, nil
}

// Verify the reachable mailbox and both copies before retiring source data.
// A tenant can rename directories or keep writing even with Dovecot stopped.
// Such changes must leave the migrating tree available for an operator retry.
func verifyMailboxCopies(homePath string, mailbox, archive *tenantfs.Dir, mp mailboxPlan) (err error) {
	home, err := tenantfs.OpenRoot(homePath)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, home.Close()) }()
	domain, err := home.OpenPath(tenantMailRoot, mp.domain)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, domain.Close()) }()
	current, err := openPlannedDir(domain, mp.local, mp.mailboxInfo)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, current.Close()) }()
	src, err := openPlannedDir(mailbox, migratingMaildir, mp.migratingInfo)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, src.Close()) }()
	live, err := openPlannedDir(mailbox, liveMaildir, mp.liveInfo)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, live.Close()) }()
	saved, err := archive.OpenPath(mp.domain, mp.local, migratingMaildir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, saved.Close()) }()
	for _, copyDir := range []*tenantfs.Dir{live, saved} {
		var check mailboxPlan
		if err := check.classify(src, copyDir, ""); err != nil {
			return err
		}
		if len(check.mergeDirs)+len(check.mergeFiles)+len(check.conflicts) != 0 {
			return fmt.Errorf("migrating mail no longer matches completed copy %s", copyDir.Path())
		}
	}
	return nil
}

// archiveMailbox copies the mailbox's migrating tree to
// <archive>/<domain>/<local>/Maildir.migrating, keeping modes, owners and
// modification times for the rollback rsync. The source is read through the
// held mailbox descriptor, and each archive directory stays root-owned 0700
// until its contents are written.
func archiveMailbox(mailbox, archive *tenantfs.Dir, mp mailboxPlan) (err error) {
	runTestHook(stageArchive, mailbox.Path())
	src, err := openPlannedDir(mailbox, migratingMaildir, mp.migratingInfo)
	if err != nil {
		return fmt.Errorf("open migrating Maildir: %w", err)
	}
	defer func() { err = errors.Join(err, src.Close()) }()
	srcInfo, err := src.Stat()
	if err != nil {
		return err
	}
	parent, err := archive.EnsurePath(0o700, nil, mp.domain, mp.local)
	if err != nil {
		return fmt.Errorf("create archive directory: %w", err)
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	return archiveDir(src, srcInfo, parent, migratingMaildir)
}

// archiveDir copies the directory src, described by srcInfo, to name below
// parent, then gives the copy the source's mode and owner.
func archiveDir(src *tenantfs.Dir, srcInfo tenantfs.Info, parent *tenantfs.Dir, name string) (err error) {
	dst, err := parent.EnsureDir(name, 0o700)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	names, err := src.ReadDirNames()
	if err != nil {
		return err
	}
	for _, entry := range names {
		info, err := src.Lstat(entry)
		if err != nil {
			return err
		}
		path := filepath.Join(src.Path(), entry)
		switch {
		case info.IsSymlink():
			return fmt.Errorf("archive source %s must not be a symlink", path)
		case info.IsDir():
			err = archiveSubdir(src, dst, entry)
		case !info.IsRegular():
			return fmt.Errorf("archive source %s is not a regular file", path)
		default:
			err = copyEntry(src, entry, dst, nil)
		}
		if err != nil {
			return err
		}
	}
	return ownDir(dst, srcInfo.Mode.Perm(), srcInfo.UID, srcInfo.GID)
}

func archiveSubdir(src, dst *tenantfs.Dir, name string) (err error) {
	child, err := src.OpenDir(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, child.Close()) }()
	info, err := child.Stat()
	if err != nil {
		return err
	}
	return archiveDir(child, info, dst, name)
}

// mergeMailbox adds the planned directories and files to the live Maildir.
// Every live directory is reached from the held mailbox descriptor one entry
// at a time and gets the tenant as owner and the source mode through its own
// descriptor; every file is written by temporary file and linked in only
// where nothing exists yet.
func mergeMailbox(mailbox *tenantfs.Dir, mp mailboxPlan, uid, gid int) (err error) {
	live, err := openPlannedDir(mailbox, liveMaildir, mp.liveInfo)
	if err != nil {
		return fmt.Errorf("open live Maildir: %w", err)
	}
	defer func() { err = errors.Join(err, live.Close()) }()
	migrating, err := openPlannedDir(mailbox, migratingMaildir, mp.migratingInfo)
	if err != nil {
		return fmt.Errorf("open migrating Maildir: %w", err)
	}
	defer func() { err = errors.Join(err, migrating.Close()) }()
	for _, rd := range mp.mergeDirs {
		if err := mergeDir(live, rd, uid, gid); err != nil {
			return err
		}
	}
	for _, rf := range mp.mergeFiles {
		if err := mergeFile(live, migrating, rf, uid, gid); err != nil {
			return fmt.Errorf("copy %s: %w", rf.rel, err)
		}
	}
	return nil
}

func mergeDir(live *tenantfs.Dir, rd relFile, uid, gid int) (err error) {
	names, err := tenantfs.SplitPath(rd.rel)
	if err != nil {
		return err
	}
	dir, err := live.EnsurePath(rd.info.Mode.Perm(), nil, names...)
	if err != nil {
		return fmt.Errorf("create directory %s: %w", filepath.Join(live.Path(), rd.rel), err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	return ownDir(dir, rd.info.Mode.Perm(), uid, gid)
}

func mergeFile(live, migrating *tenantfs.Dir, rf relFile, uid, gid int) (err error) {
	names, err := tenantfs.SplitPath(rf.rel)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return fmt.Errorf("merge file %q has no name", rf.rel)
	}
	parentNames, name := names[:len(names)-1], names[len(names)-1]
	srcParent, err := migrating.OpenPath(parentNames...)
	if err != nil {
		return fmt.Errorf("open source parent: %w", err)
	}
	defer func() { err = errors.Join(err, srcParent.Close()) }()
	srcParentInfo, err := srcParent.Stat()
	if err != nil {
		return err
	}
	dstParent, err := live.EnsurePath(srcParentInfo.Mode.Perm(), nil, parentNames...)
	if err != nil {
		return fmt.Errorf("open live parent: %w", err)
	}
	defer func() { err = errors.Join(err, dstParent.Close()) }()
	if err := ownDir(dstParent, srcParentInfo.Mode.Perm(), uid, gid); err != nil {
		return err
	}
	runTestHook(stageMergeFile, dstParent.Path())
	return copyEntry(srcParent, name, dstParent, &fileOwner{uid: uid, gid: gid})
}

// ownDir gives dir the owner uid:gid and the mode perm through its
// descriptor. A directory cannot be hard-linked, so the descriptor names only
// this entry.
func ownDir(dir *tenantfs.Dir, perm fs.FileMode, uid, gid int) error {
	runTestHook(stageOwnDir, dir.Path())
	if err := dir.EnsureOwner(uid, gid); err != nil {
		return err
	}
	return dir.Chmod(perm)
}

type fileOwner struct {
	uid int
	gid int
}

// copyEntry copies the regular file name from src into dst under the same
// name, never replacing an entry already there. The copy keeps the source's
// mode and modification time and is owned by owner, or by the source's owner
// when owner is nil; all of it is applied through the new file's descriptor
// before it appears.
func copyEntry(src *tenantfs.Dir, name string, dst *tenantfs.Dir, owner *fileOwner) (err error) {
	in, info, err := src.OpenFile(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	uid, gid := info.UID, info.GID
	if owner != nil {
		uid, gid = owner.uid, owner.gid
	}
	return dst.ReplaceFile(name, tenantfs.ReplaceOptions{
		TempPrefix: copyTempPrefix,
		Perm:       info.Mode.Perm(),
		Chown:      func(f *os.File) error { return f.Chown(uid, gid) },
		Sync:       true,
		ModTime:    info.ModTime,
		Exclusive:  true,
	}, func(w io.Writer) error {
		return readSnapshot(w, in, info)
	})
}

// Bound reads to the descriptor's opening size, so a growing tenant file
// cannot keep the privileged tool copying forever. Reject truncation or a
// changed snapshot instead of publishing incomplete or inconsistent mail.
func readSnapshot(w io.Writer, in *os.File, info tenantfs.Info) error {
	runTestHook(stageRead, in.Name())
	if _, err := io.CopyN(w, in, info.Size); err != nil {
		return fmt.Errorf("read %s: %w", in.Name(), err)
	}
	after, err := in.Stat()
	if err != nil {
		return err
	}
	if after.Size() != info.Size || !after.ModTime().Equal(info.ModTime) {
		return fmt.Errorf("source %s changed while reading", in.Name())
	}
	return nil
}

func runToolCommand(command string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), externalCommandTimeout)
	defer cancel()
	return runExternalCommand(ctx, command, args...)
}

func runCommand(ctx context.Context, command string, args ...string) error {
	cmd := exec.CommandContext(ctx, command, args...) // #nosec G204 -- command names and args are fixed by the tool implementation.
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func isUnder(child, root string) bool {
	c, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	r, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(r, c)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func auditOK(path, tenant, mode, message string) error {
	return auditWrite(path, tenant, mode, "ok", message)
}

func auditFail(path, tenant, mode, step, message string) error {
	return auditWrite(path, tenant, mode, "error", fmt.Sprintf("%s: %s", step, message))
}

func recordAuditFailure(stderr io.Writer, path, tenant, mode, step, message string) {
	if err := auditFail(path, tenant, mode, step, message); err != nil {
		fmt.Fprintf(stderr, "unblock-maildir-migrating: audit log: %s\n", err.Error())
	}
}

func auditWrite(path, tenant, mode, result, message string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("audit log path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640) // #nosec G302 -- audit log on shared ops group
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	rec := map[string]string{
		"ts":      nowUTC().Format(time.RFC3339Nano),
		"tool":    "unblock-maildir-migrating",
		"tenant":  tenant,
		"mode":    mode,
		"result":  result,
		"message": message,
	}
	enc := json.NewEncoder(f)
	encodeErr := enc.Encode(rec)
	closeErr := f.Close()
	if encodeErr != nil {
		return fmt.Errorf("encode %s: %w", path, encodeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", path, closeErr)
	}
	return nil
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
