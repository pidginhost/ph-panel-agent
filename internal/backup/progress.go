package backup

const (
	ProgressStatusStarted   = "started"
	ProgressStatusCompleted = "completed"
	ProgressStatusFailed    = "failed"
)

// ProgressEvent describes one observable step in a backup lifecycle.
// The runner emits these best-effort; consumers must not use them as
// the source of truth for success or failure. The RPC result remains
// authoritative.
type ProgressEvent struct {
	Operation      string
	Step           string
	Status         string
	TenantID       string
	Username       string
	CatalogID      string
	SnapshotID     string
	DatabaseName   string
	DatabaseEngine string
	Message        string
	Bytes          int64
}

// ProgressReporter receives runner progress events.
type ProgressReporter func(ProgressEvent)

// WithProgressReporter attaches a best-effort progress callback and
// returns the runner for call-site chaining.
func (r *Runner) WithProgressReporter(reporter ProgressReporter) *Runner {
	r.progress = reporter
	return r
}

func (r *Runner) emitProgress(evt ProgressEvent) {
	if r == nil || r.progress == nil {
		return
	}
	r.progress(evt)
}

func (r *Runner) emitTenantProgress(t TenantSpec, operation, step, status, message string) {
	r.emitProgress(ProgressEvent{
		Operation: operation,
		Step:      step,
		Status:    status,
		TenantID:  t.ID,
		Username:  t.Username,
		CatalogID: t.CatalogID,
		Message:   message,
	})
}

func (r *Runner) emitDatabaseProgress(t TenantSpec, operation, step, status string, db DatabaseRef, message string) {
	r.emitProgress(ProgressEvent{
		Operation:      operation,
		Step:           step,
		Status:         status,
		TenantID:       t.ID,
		Username:       t.Username,
		CatalogID:      t.CatalogID,
		DatabaseName:   db.Name,
		DatabaseEngine: db.Engine,
		Message:        message,
	})
}
