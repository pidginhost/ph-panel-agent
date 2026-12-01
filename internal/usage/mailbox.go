package usage

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// MailboxReporter emits per-mailbox disk usage by parsing
// `doveadm quota get -A` every 10 minutes. Each STORAGE row
// becomes one `mailbox_usage` event with metadata
// {address, used_mb, quota_mb}; the panel rolls the figure into
// `email_accounts.used_mb` so admins + tenants can see "this
// mailbox is at 234 / 250 MB" without ssh.
//
// `doveadm quota get -A` lists every dovecot user. Output depends on the
// quota root name. Older/simple roots look like:
//
//	Quota name                       Type    Value     Limit    %
//	user info@example.com            STORAGE 12345     250000   4
//	user info@example.com            MESSAGE 250       -        0
//
// A named root such as "User quota" prints the username first:
//
//	Username                 Quota name Type    Value  Limit  %
//	info@example.com         User quota STORAGE 12345  250000 4
//
// We parse only STORAGE rows; values are in KiB. A "-" Limit
// means "no quota" — we skip emit since the panel doesn't have
// a "no quota" sentinel for the int column. Rows with a numeric
// Limit emit as-is.
type MailboxReporter struct {
	exec    platform.Executor
	emitter Emitter

	// Interval bounds tick cadence. Zero defaults to 10 minutes
	// — mailbox usage changes slowly compared to bandwidth, and
	// every dovecot user gets queried per tick.
	Interval time.Duration

	mu sync.Mutex
}

// NewMailboxReporter constructs the collector. nil exec is a
// programming error and surfaces here.
func NewMailboxReporter(exec platform.Executor, emitter Emitter) (*MailboxReporter, error) {
	if exec == nil {
		return nil, errors.New("usage: nil executor")
	}
	return &MailboxReporter{
		exec:     exec,
		emitter:  emitter,
		Interval: 10 * time.Minute,
	}, nil
}

// Run drives the periodic loop until ctx is cancelled.
func (r *MailboxReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 10 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("mailbox reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("mailbox reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one pass. Exposed for tests.
func (r *MailboxReporter) CollectAndEmit(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	res, err := r.exec.Run(ctx, "doveadm", "quota", "get", "-A")
	if err != nil {
		return fmt.Errorf("doveadm quota get: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("doveadm quota get: exit %d: %s", res.ExitCode, res.Stderr)
	}

	scanner := bufio.NewScanner(strings.NewReader(res.Stdout))
	for scanner.Scan() {
		line := scanner.Text()
		row, ok := parseQuotaRow(line)
		if !ok {
			continue
		}
		r.emit(row)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan doveadm output: %w", err)
	}
	return nil
}

// quotaRow is one parsed STORAGE row from doveadm.
type quotaRow struct {
	address string
	usedMB  int
	quotaMB int
}

// parseQuotaRow recognises both "user <address> STORAGE <kib> ..." and
// "<address> <quota root words> STORAGE <kib> ...". Header, MESSAGE-typed,
// and malformed lines are skipped silently.
//
// Dovecot's columns are whitespace-separated and the address itself can't
// contain whitespace. The quota root name can contain spaces, so locate the
// STORAGE type column instead of relying on a fixed index.
func parseQuotaRow(line string) (quotaRow, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return quotaRow{}, false
	}
	if fields[0] == "Quota" || fields[0] == "Username" {
		return quotaRow{}, false // header
	}

	addrIdx := 0
	searchStart := 1
	if fields[0] == "user" {
		addrIdx = 1
		searchStart = 2
	}
	if len(fields) <= addrIdx {
		return quotaRow{}, false
	}
	addr := fields[addrIdx]

	storageIdx := -1
	for i := searchStart; i < len(fields); i++ {
		if fields[i] == "STORAGE" {
			storageIdx = i
			break
		}
	}
	if storageIdx == -1 || storageIdx+2 >= len(fields) {
		return quotaRow{}, false
	}
	usedKB, err := strconv.Atoi(fields[storageIdx+1])
	if err != nil {
		return quotaRow{}, false
	}
	limitField := fields[storageIdx+2]
	if limitField == "-" {
		// No quota set — skip emit; the panel's used_mb column is
		// still useful (we'd want to show usage even without a
		// limit) but the panel-side handler won't write a row
		// missing quota_mb. Future work: emit with quota_mb=0
		// meaning "unlimited" once the column allows it.
		return quotaRow{}, false
	}
	limitKB, err := strconv.Atoi(limitField)
	if err != nil {
		return quotaRow{}, false
	}
	if !strings.Contains(addr, "@") {
		return quotaRow{}, false
	}
	return quotaRow{
		address: addr,
		usedMB:  (usedKB + 1023) / 1024, // round up so a 0.5 MB tenant doesn't read 0
		quotaMB: (limitKB + 1023) / 1024,
	}, true
}

func (r *MailboxReporter) emit(row quotaRow) {
	if r.emitter == nil {
		return
	}
	r.emitter.Emit(control.Event{
		Type:         "mailbox_usage",
		Severity:     "info",
		ResourceType: "email",
		ResourceID:   row.address,
		Message:      fmt.Sprintf("mailbox %s: %d MB / %d MB", row.address, row.usedMB, row.quotaMB),
		Metadata: map[string]string{
			"address":   row.address,
			"used_mb":   strconv.Itoa(row.usedMB),
			"quota_mb":  strconv.Itoa(row.quotaMB),
			"sample_id": uuid.NewString(),
		},
	})
}
