// Package drafthttp serves the agent's `/api/drafts/{id}` HTTP
// route. The panel webmail's `draft.AgentTransport` builds requests
// against this surface; the handler delegates to the per-tenant
// `draftimap.Wrapper` resolved through a `Manager` so each
// authenticated tenant gets its own wrapper state (per-draft mutex
// table, refs-file lock).
//
// Routes:
//
//	PUT /api/drafts/{uuid}    message/rfc822 body, optional
//	                           If-Match revision header; returns
//	                           201 on create and 200 on update.
//	GET /api/drafts/{uuid}    returns the MIME body the wrapper
//	                           last stored.
//	DELETE /api/drafts/{uuid} expunges the draft.
//
// Auth comes from the listener: the listener's auth wrapper has
// already validated the tenant's IMAP password and stamped a
// `state.TenantIdentity` onto the request context. The handler
// reads the identity via `backend.AuthFromContext`.
//
// The handler defends in depth: missing identity is a 500 with
// no leaked details. Bodies above the configured `max_body_bytes`
// return 413 via `http.MaxBytesReader`. Revision conflicts return
// 412; not-found returns 404; malformed input returns 400.
package drafthttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/draftimap"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// RoutePrefix is the ServeMux pattern the listener mounts.
// `/api/drafts/blob/` (draftblobs) is a more specific prefix; the
// ServeMux dispatches to the blob handler for blob requests and to
// this handler for `/api/drafts/{uuid}`.
const RoutePrefix = "/api/drafts/"

// Headers the handler reads / sets. Kept in one place so the panel
// AgentTransport (apps/webmail/internal/domain/draft) stays in
// lock-step with the wire shape.
const (
	HeaderDraftRevision = "X-PHPanel-Draft-Revision"
	HeaderAttachmentSHA = "X-PHPanel-Attachment-SHA256"
	HeaderIfMatch       = "If-Match"
	HeaderContentType   = "Content-Type"

	contentTypeRFC822 = "message/rfc822"
)

// Manager is the narrow surface the handler needs from the
// per-tenant wrapper manager (Phase 6.1 B3). Defining the interface
// here lets B2's tests inject a stub without depending on B3's
// type.
type Manager interface {
	WrapperFor(ctx context.Context, id state.TenantIdentity) (Wrapper, error)
}

// Wrapper is the narrow surface the handler invokes against
// `draftimap.Wrapper`. Methods preserve the contract of the real
// wrapper exactly.
type Wrapper interface {
	Save(ctx context.Context, mailbox string, in draftimap.SaveInput) (draftimap.Revision, error)
	Get(ctx context.Context, mailbox, draftID string) ([]byte, []string, draftimap.Revision, error)
	Delete(ctx context.Context, mailbox, draftID string) error
}

// Handler implements the HTTP routes. Construct via New.
type Handler struct {
	manager      Manager
	logger       *slog.Logger
	maxBodyBytes int64
	metrics      *draftMetrics
}

// New builds a Handler. maxBodyBytes must be positive; passing 0
// or negative defaults to the 50 MiB cap the spec requires.
func New(manager Manager, logger *slog.Logger, maxBodyBytes int64) (*Handler, error) {
	if manager == nil {
		return nil, errors.New("drafthttp: manager is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 50 << 20
	}
	return &Handler{manager: manager, logger: logger, maxBodyBytes: maxBodyBytes, metrics: defaultDraftMetrics}, nil
}

// NewUnavailable returns a mounted draft handler for agents whose draft
// backend cannot be configured. Keeping the route mounted lets the
// panel distinguish backend-unavailable from draft-not-found.
func NewUnavailable(logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return unavailableHandler{logger: logger, metrics: defaultDraftMetrics}
}

// ServeHTTP routes the request by method and parsed draft id.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.observe(w, r, h.serveHTTP)
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	draftID, ok := draftIDFromRequest(w, r)
	if !ok {
		return
	}

	identity, err := backend.AuthFromContext(r.Context())
	if err != nil {
		h.logger.Error("drafthttp: authentication context missing",
			"path", r.URL.Path,
		)
		http.Error(w, "internal authentication error", http.StatusInternalServerError)
		return
	}
	if strings.TrimSpace(identity.Username) == "" {
		http.Error(w, "internal authentication error", http.StatusInternalServerError)
		return
	}
	if !methodAllowed(w, r) {
		return
	}

	wrapper, err := h.manager.WrapperFor(r.Context(), identity)
	if err != nil {
		h.logger.Error("drafthttp: manager wrapper for tenant",
			"tenant_id", identity.TenantID,
			"err", err.Error(),
		)
		http.Error(w, "draft backend unavailable", http.StatusServiceUnavailable)
		return
	}
	if isNilWrapper(wrapper) {
		h.logger.Error("drafthttp: manager returned nil wrapper",
			"tenant_id", identity.TenantID,
		)
		http.Error(w, "draft backend unavailable", http.StatusServiceUnavailable)
		return
	}

	switch r.Method {
	case http.MethodPut:
		h.handlePut(w, r, wrapper, identity.Username, draftID)
	case http.MethodGet:
		h.handleGet(w, r, wrapper, identity.Username, draftID)
	case http.MethodDelete:
		h.handleDelete(w, r, wrapper, identity.Username, draftID)
	}
}

func (h *Handler) handlePut(w http.ResponseWriter, r *http.Request, wrapper Wrapper, mailbox, draftID string) {
	ct := strings.TrimSpace(r.Header.Get(HeaderContentType))
	if !isRFC822ContentType(ct) {
		http.Error(w, "Content-Type must be message/rfc822", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(baseResponseWriter(w), r.Body, h.maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		// MaxBytesReader returns a `*http.MaxBytesError` on overflow.
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}

	hashes := r.Header.Values(HeaderAttachmentSHA)
	input := draftimap.SaveInput{
		DraftID:          draftID,
		MIMEBody:         body,
		AttachmentHashes: hashes,
	}
	if rev := strings.TrimSpace(r.Header.Get(HeaderIfMatch)); rev != "" {
		parsed, err := draftimap.ParseRevision(rev)
		if err != nil {
			http.Error(w, "malformed If-Match", http.StatusBadRequest)
			return
		}
		input.IfMatch = &parsed
	}
	status := http.StatusCreated
	if input.IfMatch != nil {
		status = http.StatusOK
	}
	revision, err := wrapper.Save(r.Context(), mailbox, input)
	switch {
	case errors.Is(err, draftimap.ErrRevisionConflict):
		http.Error(w, "revision conflict", http.StatusPreconditionFailed)
		return
	case errors.Is(err, draftimap.ErrBadInput):
		http.Error(w, "bad input", http.StatusBadRequest)
		return
	case errors.Is(err, draftimap.ErrNotFound):
		http.Error(w, "draft not found", http.StatusNotFound)
		return
	case err != nil:
		h.logger.Error("drafthttp: save", "draft_id", draftID, "err", err.Error())
		http.Error(w, "save failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set(HeaderDraftRevision, revision.String())
	w.WriteHeader(status)
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request, wrapper Wrapper, mailbox, draftID string) {
	body, hashes, revision, err := wrapper.Get(r.Context(), mailbox, draftID)
	switch {
	case errors.Is(err, draftimap.ErrNotFound):
		http.Error(w, "draft not found", http.StatusNotFound)
		return
	case err != nil:
		h.logger.Error("drafthttp: get", "draft_id", draftID, "err", err.Error())
		http.Error(w, "get failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set(HeaderContentType, contentTypeRFC822)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set(HeaderDraftRevision, revision.String())
	for _, hash := range hashes {
		w.Header().Add(HeaderAttachmentSHA, hash)
	}
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, bytes.NewReader(body)); err != nil {
		h.logger.Warn("drafthttp: write body", "err", err.Error())
	}
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request, wrapper Wrapper, mailbox, draftID string) {
	err := wrapper.Delete(r.Context(), mailbox, draftID)
	switch {
	case errors.Is(err, draftimap.ErrNotFound):
		http.Error(w, "draft not found", http.StatusNotFound)
		return
	case err != nil:
		h.logger.Error("drafthttp: delete", "draft_id", draftID, "err", err.Error())
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type unavailableHandler struct {
	logger  *slog.Logger
	metrics *draftMetrics
}

func (h unavailableHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.observe(w, r, h.serveHTTP)
}

func (h unavailableHandler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := draftIDFromRequest(w, r); !ok {
		return
	}
	identity, err := backend.AuthFromContext(r.Context())
	if err != nil {
		h.logger.Error("drafthttp: authentication context missing",
			"path", r.URL.Path,
		)
		http.Error(w, "internal authentication error", http.StatusInternalServerError)
		return
	}
	if strings.TrimSpace(identity.Username) == "" {
		http.Error(w, "internal authentication error", http.StatusInternalServerError)
		return
	}
	if !methodAllowed(w, r) {
		return
	}
	http.Error(w, "draft backend unavailable", http.StatusServiceUnavailable)
}

func (h *Handler) observe(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request)) {
	observeRequest(w, r, h.metrics, next)
}

func (h unavailableHandler) observe(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request)) {
	observeRequest(w, r, h.metrics, next)
}

func observeRequest(w http.ResponseWriter, r *http.Request, metrics *draftMetrics, next func(http.ResponseWriter, *http.Request)) {
	rec := &statusRecorder{ResponseWriter: w}
	start := time.Now()
	next(rec, r)
	if metrics != nil {
		metrics.observe(opFromMethod(r.Method), rec.finalStatus(), time.Since(start))
	}
}

func draftIDFromRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !strings.HasPrefix(r.URL.Path, RoutePrefix) {
		http.NotFound(w, r)
		return "", false
	}
	suffix := strings.TrimPrefix(r.URL.Path, RoutePrefix)
	suffix = strings.TrimRight(suffix, "/")
	if suffix == "" || strings.Contains(suffix, "/") {
		http.Error(w, "draft id required", http.StatusBadRequest)
		return "", false
	}
	draftID, err := uuid.Parse(suffix)
	if err != nil {
		http.Error(w, "malformed draft id", http.StatusBadRequest)
		return "", false
	}
	return draftID.String(), true
}

func methodAllowed(w http.ResponseWriter, r *http.Request) bool {
	switch r.Method {
	case http.MethodPut, http.MethodGet, http.MethodDelete:
		return true
	default:
		w.Header().Set("Allow", "PUT, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
}

func isRFC822ContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mediaType, contentTypeRFC822)
}

func isNilWrapper(wrapper Wrapper) bool {
	if wrapper == nil {
		return true
	}
	v := reflect.ValueOf(wrapper)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status != 0 {
		return
	}
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(body)
}

func (r *statusRecorder) finalStatus() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}

func baseResponseWriter(w http.ResponseWriter) http.ResponseWriter {
	if rec, ok := w.(*statusRecorder); ok {
		return rec.ResponseWriter
	}
	return w
}

func opFromMethod(method string) string {
	switch method {
	case http.MethodPut:
		return "put"
	case http.MethodGet:
		return "get"
	case http.MethodDelete:
		return "delete"
	default:
		return "other"
	}
}

func errorReason(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusRequestEntityTooLarge:
		return "payload_too_large"
	case http.StatusPreconditionFailed:
		return "revision_conflict"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusServiceUnavailable:
		return "backend_unavailable"
	default:
		if status >= 500 {
			return "internal"
		}
		return ""
	}
}

type draftMetrics struct {
	requestSeconds *prometheus.HistogramVec
	errorsTotal    *prometheus.CounterVec
}

var defaultDraftMetrics = newDraftMetrics()

func newDraftMetrics() *draftMetrics {
	return &draftMetrics{
		requestSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "webmail_agent_draft_request_seconds",
			Help:    "Duration of agent draft HTTP requests.",
			Buckets: prometheus.DefBuckets,
		}, []string{"op"}),
		errorsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "webmail_agent_draft_errors_total",
			Help: "Agent draft HTTP errors by bounded reason.",
		}, []string{"reason"}),
	}
}

// RegisterMetrics registers the draft HTTP metrics on the supplied
// registry. The agent metrics server calls this for the private
// registry it exposes at /metrics.
func RegisterMetrics(reg *prometheus.Registry) error {
	return defaultDraftMetrics.register(reg)
}

func (m *draftMetrics) register(reg *prometheus.Registry) error {
	if m == nil {
		return errors.New("drafthttp: metrics are nil")
	}
	if reg == nil {
		return errors.New("drafthttp: metrics registry is nil")
	}
	for _, collector := range []prometheus.Collector{m.requestSeconds, m.errorsTotal} {
		if err := reg.Register(collector); err != nil {
			var already prometheus.AlreadyRegisteredError
			if errors.As(err, &already) {
				continue
			}
			return err
		}
	}
	return nil
}

func (m *draftMetrics) observe(op string, status int, elapsed time.Duration) {
	if m == nil {
		return
	}
	m.requestSeconds.WithLabelValues(op).Observe(elapsed.Seconds())
	if reason := errorReason(status); reason != "" {
		m.errorsTotal.WithLabelValues(reason).Inc()
	}
}
