package cron

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

var (
	usernameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)
	cronFieldRE = regexp.MustCompile(`^[0-9*/,\-A-Za-z]+$`)
)

var shortcuts = map[string]bool{
	"@reboot":   true,
	"@yearly":   true,
	"@annually": true,
	"@monthly":  true,
	"@weekly":   true,
	"@daily":    true,
	"@midnight": true,
	"@hourly":   true,
}

// Provisioner renders tenant scheduled tasks into cron.d files.
type Provisioner struct {
	cronDir    string
	cgroupBase string
	cgexecPath string
	cronie     bool
}

// NewProvisioner creates a cron provisioner rooted at cronDir. Production
// passes /etc/cron.d; tests pass a temp directory. cgroupBase is the root of
// the phpanel cgroup hierarchy (e.g. /sys/fs/cgroup/phpanel) and cgexecPath is
// the absolute path to the phpanel-cgexec binary.
func NewProvisioner(cronDir, cgroupBase, cgexecPath string) *Provisioner {
	return &Provisioner{cronDir: cronDir, cgroupBase: cgroupBase, cgexecPath: cgexecPath}
}

// WithCronie marks the host's cron daemon as cronie, which takes commands far
// longer than the panel stores. Debian cron does not.
func (p *Provisioner) WithCronie() *Provisioner {
	p.cronie = true
	return p
}

func (p *Provisioner) Name() string { return "cron" }

func (p *Provisioner) Provision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if err := validateTenant(tenant); err != nil {
		return nil, err
	}
	enabled, err := enabledJobs(tenant.CronJobs)
	if err != nil {
		return nil, err
	}
	// cron ignores the whole file over one line it cannot parse, so a job it
	// would refuse is left out and the account's other jobs keep running.
	result := &provisioner.Result{}
	enabled = slices.DeleteFunc(enabled, func(job provisioner.CronJobInfo) bool {
		reason := p.refusedByCron(tenant.Username, job)
		if reason == "" {
			return false
		}
		slog.Warn("scheduled job left out: cron would refuse it", "tenant", tenant.Username, "job", job.ID, "reason", reason)
		result.Messages = append(result.Messages, fmt.Sprintf("scheduled job %s left out: %s", job.ID, reason))
		return true
	})
	if len(enabled) == 0 {
		changed, err := p.removeTenantFile(tenant.Username)
		if err != nil {
			return nil, err
		}
		if changed {
			result.Changed = 1
		}
		return result, nil
	}

	// Each line runs phpanel-cgexec as root, which drops to the account the
	// username names. Write it only for the account the system stage
	// established this pass: ids on the tenant that clear the tenant floor.
	if err := platform.CheckTenantIDs(tenant.UID, tenant.GID); err != nil {
		return nil, fmt.Errorf("cron for %s: tenant account not established: %w", tenant.Username, err)
	}
	body := p.render(tenant.Username, enabled)
	changed, err := p.writeTenantFile(tenant.Username, body)
	if err != nil {
		return nil, err
	}
	if changed {
		result.Changed = len(enabled)
	}
	return result, nil
}

func (p *Provisioner) Deprovision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if err := validateTenantIdentity(tenant); err != nil {
		return nil, err
	}
	changed, err := p.removeTenantFile(tenant.Username)
	if err != nil {
		return nil, err
	}
	if changed {
		return &provisioner.Result{Changed: 1}, nil
	}
	return &provisioner.Result{}, nil
}

func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Deprovision(ctx, tenant)
}

func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Provision(ctx, tenant)
}

func (p *Provisioner) Validate(_ context.Context) error {
	if strings.TrimSpace(p.cronDir) == "" {
		return fmt.Errorf("cron dir is required")
	}
	return nil
}

func validateTenant(tenant *provisioner.TenantInfo) error {
	if err := validateTenantIdentity(tenant); err != nil {
		return err
	}
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return fmt.Errorf("cron: %w", err)
	}
	for _, job := range tenant.CronJobs {
		if !job.Enabled {
			continue
		}
		if err := validateJob(job); err != nil {
			return err
		}
	}
	return nil
}

// validateTenantIdentity is the path-safety check every operation needs. It
// deliberately admits reserved names so Suspend and Deprovision can still
// remove a cron file written for one before Provision refused them;
// validateTenant adds the reserved-name check for writes.
func validateTenantIdentity(tenant *provisioner.TenantInfo) error {
	if tenant == nil {
		return fmt.Errorf("tenant is required")
	}
	if !usernameRE.MatchString(tenant.Username) {
		return fmt.Errorf("unsafe cron username")
	}
	return nil
}

func validateJob(job provisioner.CronJobInfo) error {
	if strings.TrimSpace(job.ID) == "" {
		return fmt.Errorf("cron job id required")
	}
	if validateSchedule(job.Schedule) != nil {
		return fmt.Errorf("invalid cron schedule for job %s", job.ID)
	}
	if strings.TrimSpace(job.Command) == "" {
		return fmt.Errorf("cron command required for job %s", job.ID)
	}
	for _, value := range []string{job.Command, job.Comment} {
		if containsControl(value) {
			return fmt.Errorf("unsafe cron line for job %s", job.ID)
		}
	}
	return nil
}

func validateSchedule(schedule string) error {
	if strings.IndexFunc(schedule, func(r rune) bool { return r != ' ' && r != '\t' && unicode.IsSpace(r) }) >= 0 {
		return fmt.Errorf("invalid cron field separator")
	}
	schedule = strings.TrimSpace(schedule)
	if schedule == "" {
		return fmt.Errorf("schedule required")
	}
	if shortcuts[schedule] {
		return nil
	}
	fields := strings.Fields(schedule)
	if len(fields) != 5 {
		return fmt.Errorf("expected five cron fields")
	}
	for _, field := range fields {
		if !cronFieldRE.MatchString(field) {
			return fmt.Errorf("invalid cron field")
		}
	}
	return nil
}

// Debian cron refuses a filled buffer. Cronie truncates at its last byte.
const (
	maxDebianCommand = 998
	maxCronieCommand = 131071
)

// refusedByCron says why the host's cron daemon would refuse a job's line, or
// returns "".
func (p *Provisioner) refusedByCron(username string, job provisioner.CronJobInfo) string {
	limit, valid := maxDebianCommand, scheduleInRange
	if p.cronie {
		limit, valid = maxCronieCommand, func(schedule string) bool { return scheduleFits(schedule, 131071) }
	}
	if !valid(job.Schedule) {
		return "the schedule has a value cron does not accept"
	}
	if len(p.commandField(username, job)) > limit {
		return "the command is too long for cron"
	}
	return ""
}

// scheduleFields are cron's five fields: their range and, for months and week
// days, the names that stand for the numbers from low up.
var scheduleFields = [5]struct {
	low, high int
	names     []string
}{
	{0, 59, nil},
	{0, 23, nil},
	{1, 31, nil},
	{1, 12, []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}},
	{0, 7, []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}},
}

// scheduleInRange reports whether cron accepts the values of a schedule that
// passed validateSchedule. Like cron, it takes a step only after * or a range.
func scheduleInRange(schedule string) bool {
	return scheduleFits(schedule, 999)
}

func scheduleFits(schedule string, maxNumber int) bool {
	if validateSchedule(schedule) != nil {
		return false
	}
	schedule = strings.TrimSpace(schedule)
	if shortcuts[schedule] {
		return true
	}
	for i, text := range strings.Fields(schedule) {
		field := scheduleFields[i]
		value := func(s string) (int, bool) {
			if len(s) > maxNumber {
				return 0, false
			}
			if i := slices.Index(field.names, strings.ToLower(s)); i >= 0 {
				return i + field.low, true
			}
			n, err := strconv.ParseUint(s, 10, 31)
			return int(n), err == nil && int(n) >= field.low && int(n) <= field.high
		}
		for _, item := range strings.Split(text, ",") {
			span, step, stepped := strings.Cut(item, "/")
			from, to, ranged := strings.Cut(span, "-")
			start := field.low
			if span != "*" {
				var valid bool
				start, valid = value(from)
				if !valid {
					return false
				}
				if ranged {
					if _, valid = value(to); !valid {
						return false
					}
				}
			}
			if stepped {
				n, err := strconv.ParseUint(step, 10, 31)
				// Both daemons advance a signed int from the first value.
				if err != nil || n == 0 || len(step) > maxNumber || int(n) > 1<<31-1-start || span != "*" && !ranged {
					return false
				}
			}
		}
	}
	return true
}

func containsControl(value string) bool {
	return strings.ContainsAny(value, "\n\r\x00")
}

func enabledJobs(jobs []provisioner.CronJobInfo) ([]provisioner.CronJobInfo, error) {
	enabled := make([]provisioner.CronJobInfo, 0, len(jobs))
	seen := make(map[string]struct{}, len(jobs))
	for _, job := range jobs {
		if !job.Enabled {
			continue
		}
		if _, ok := seen[job.ID]; ok {
			return nil, fmt.Errorf("duplicate cron job id %s", job.ID)
		}
		seen[job.ID] = struct{}{}
		enabled = append(enabled, job)
	}
	sort.Slice(enabled, func(i, j int) bool {
		return enabled[i].ID < enabled[j].ID
	})
	return enabled, nil
}

// shellSingleQuote wraps s in single quotes so a POSIX shell passes it as a
// single literal argument. Any embedded single quote is escaped by closing the
// quote, emitting an escaped quote, and reopening (the classic backslash-quote
// idiom). This keeps a tenant cron command's shell operators (>>, &&, |,
// $(...), etc.) from being interpreted by cron's OUTER root shell — they reach
// phpanel-cgexec as one argv element and run only on the INNER,
// privilege-dropped, in-cgroup shell.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// escapeCronPercent escapes every % cron would read as the end of the
// command (crontab(5)): cron would cut the line there, inside the quoted
// command, and the root shell would never run it. A % the tenant already
// escaped as \% for crontab keeps that meaning.
func escapeCronPercent(s string) string {
	var b strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case escaped:
			escaped = false
		case ch == '\\':
			escaped = true
		case ch == '%':
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func quoteCronCommand(command string) string {
	quoted := escapeCronPercent(shellSingleQuote(command))
	var b strings.Builder
	for i := 0; i < len(quoted); i++ {
		// Debian cron collapses adjacent backslashes; Cronie preserves them.
		// Such pairs are inside single quotes here, so an empty quote boundary
		// protects them on both. Split after percent escaping to retain \% semantics.
		if i > 0 && quoted[i] == '\\' && quoted[i-1] == '\\' {
			b.WriteString("''")
		}
		b.WriteByte(quoted[i])
	}
	return b.String()
}

func (p *Provisioner) render(username string, jobs []provisioner.CronJobInfo) []byte {
	var b strings.Builder
	b.WriteString("# Managed by phpanel-server-agent. Do not edit.\n")
	b.WriteString("SHELL=/bin/bash\n")
	// The agent has no tenant contact address, and an unset MAILTO mails
	// every tenant job's output to root. Discard it instead.
	b.WriteString("MAILTO=\"\"\n")
	b.WriteString("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\n")
	for _, job := range jobs {
		b.WriteString(strings.TrimSpace(job.Schedule))
		b.WriteString(" root ")
		b.WriteString(p.commandField(username, job))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// commandField is what cron hands to its shell for a job: everything on the
// line after the user name.
func (p *Provisioner) commandField(username string, job provisioner.CronJobInfo) string {
	// Single-quote the tenant command so cron's OUTER root shell hands it to
	// phpanel-cgexec as ONE opaque argv element. Without this, shell
	// operators in a tenant-authored command (>>, &&, |, ;, $(...), quotes)
	// would be interpreted by the root, non-cgroup outer shell BEFORE cgexec
	// drops privileges. With the quoting, cgexec receives the whole command
	// as a single argument and runs it only on the inner, post-drop,
	// in-cgroup `bash -c` shell.
	field := p.cgexecPath + " " + filepath.Join(p.cgroupBase, "tenant-"+username, "cgroup.procs") + " " + username +
		" -- " + quoteCronCommand(strings.TrimSpace(job.Command))
	if comment := strings.TrimSpace(job.Comment); comment != "" {
		field += " # " + escapeCronPercent(comment)
	}
	return field
}

func (p *Provisioner) tenantPath(username string) string {
	return filepath.Join(p.cronDir, "phpanel-"+username)
}

func (p *Provisioner) writeTenantFile(username string, body []byte) (bool, error) {
	if err := os.MkdirAll(p.cronDir, 0o755); err != nil { // #nosec G301 -- cron.d directories must be traversable by the cron service.
		return false, fmt.Errorf("create cron dir: %w", err)
	}
	// Root-only: tenant commands often carry credentials, and tenant jails
	// see the host /etc. Debian cron and cronie both run root-owned 0600
	// files; a mode change alone rewrites a legacy 0644 file. The temp file
	// name starts with a dot, which both daemons skip.
	// Cron also requires an agent-owned file with a single link.
	path := p.tenantPath(username)
	changed, err := provisioner.WriteGroupFileIfChanged(path, body, 0o600, os.Getegid())
	if err != nil {
		err = fmt.Errorf("write cron file: %w", err)
	}
	return retireLegacyTemp(path, changed, err)
}

func (p *Provisioner) removeTenantFile(username string) (bool, error) {
	path := p.tenantPath(username)
	changed, err := unlinkCronFile(path)
	return retireLegacyTemp(path, changed, err)
}

// An interrupted write by an older agent can leave a readable copy of the
// commands. Retire that exact name even on a no-op or a failed update.
func retireLegacyTemp(path string, changed bool, err error) (bool, error) {
	removed, cleanupErr := unlinkCronFile(path + ".tmp")
	return changed || removed, errors.Join(err, cleanupErr)
}

func unlinkCronFile(path string) (bool, error) {
	if err := unix.Unlink(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("remove cron file %s: %w", path, err)
	}
	return true, nil
}
