package drafthttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/draftimap"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestNew_RejectsNilManager(t *testing.T) {
	_, err := New(nil, nil, 0)
	assert.Error(t, err)
}

func TestNewDraftIMAPManager_RejectsNilManager(t *testing.T) {
	_, err := NewDraftIMAPManager(nil)
	assert.Error(t, err)
}

func TestNewDraftIMAPManager_AdaptsConcreteManager(t *testing.T) {
	raw, err := draftimap.NewManager(stubDraftIMAPDialer{}, nil)
	require.NoError(t, err)
	manager, err := NewDraftIMAPManager(raw)
	require.NoError(t, err)

	id := state.TenantIdentity{TenantID: "t-1", Username: "alice@example.com", HomeDir: t.TempDir(), UID: 1001, GID: 1001}
	wrapper, err := manager.WrapperFor(context.Background(), id)
	require.NoError(t, err)

	assert.IsType(t, (*draftimap.Wrapper)(nil), wrapper)
}

func TestServeHTTP_RejectsMalformedDraftID(t *testing.T) {
	h := mustHandler(t, &stubManager{})
	req := newAuthedRequest(t, http.MethodGet, "/api/drafts/not-a-uuid", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestServeHTTP_RejectsMissingDraftID(t *testing.T) {
	h := mustHandler(t, &stubManager{})
	req := newAuthedRequest(t, http.MethodGet, "/api/drafts/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestServeHTTP_NoAuthContextReturns500(t *testing.T) {
	h := mustHandler(t, &stubManager{})
	req := httptest.NewRequest(http.MethodGet, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestPut_RequiresContentType(t *testing.T) {
	h := mustHandler(t, &stubManager{wrapper: &stubWrapper{}})
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+uuid.NewString(), bytes.NewReader([]byte("body")))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPut_RejectsContentTypePrefixSmuggling(t *testing.T) {
	h := mustHandler(t, &stubManager{wrapper: &stubWrapper{
		saveResp: draftimap.Revision{UIDValidity: 7, UID: 42},
	}})
	id := uuid.NewString()
	body := []byte("X-PHPanel-Draft-ID: " + id + "\r\n\r\nbody")
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader(body))
	req.Header.Set(HeaderContentType, contentTypeRFC822+"evil")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPut_AcceptsContentTypeParameters(t *testing.T) {
	h := mustHandler(t, &stubManager{wrapper: &stubWrapper{
		saveResp: draftimap.Revision{UIDValidity: 7, UID: 42},
	}})
	id := uuid.NewString()
	body := []byte("X-PHPanel-Draft-ID: " + id + "\r\n\r\nbody")
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader(body))
	req.Header.Set(HeaderContentType, "Message/RFC822; charset=utf-8")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusCreated, rec.Code)
}

func TestPut_BodyTooLargeReturns413(t *testing.T) {
	h, err := New(&stubManager{wrapper: &stubWrapper{}}, nil, 16)
	require.NoError(t, err)
	body := bytes.Repeat([]byte("A"), 1024)
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+uuid.NewString(), bytes.NewReader(body))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
}

func TestPut_RoutesToWrapper(t *testing.T) {
	wrapper := &stubWrapper{
		saveResp: draftimap.Revision{UIDValidity: 7, UID: 42},
	}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	body := []byte("X-PHPanel-Draft-ID: " + id + "\r\n\r\nbody")
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader(body))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	req.Header.Add(HeaderAttachmentSHA, strings.Repeat("a", 64))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)
	assert.Equal(t, "7:42", rec.Header().Get(HeaderDraftRevision))
	assert.Equal(t, "alice@example.com", wrapper.gotMailbox)
	assert.Equal(t, id, wrapper.gotSave.DraftID)
	assert.Equal(t, body, wrapper.gotSave.MIMEBody)
	require.Len(t, wrapper.gotSave.AttachmentHashes, 1)
	assert.Equal(t, strings.Repeat("a", 64), wrapper.gotSave.AttachmentHashes[0])
}

func TestPut_UpdateReturns200AndPassesIfMatch(t *testing.T) {
	wrapper := &stubWrapper{
		saveResp: draftimap.Revision{UIDValidity: 7, UID: 43},
	}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	body := []byte("X-PHPanel-Draft-ID: " + id + "\r\n\r\nbody")
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader(body))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	req.Header.Set(HeaderIfMatch, "7:42")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, wrapper.gotSave.IfMatch)
	assert.Equal(t, draftimap.Revision{UIDValidity: 7, UID: 42}, *wrapper.gotSave.IfMatch)
}

func TestPut_RevisionConflict_Returns412(t *testing.T) {
	wrapper := &stubWrapper{saveErr: draftimap.ErrRevisionConflict}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader([]byte("body")))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	req.Header.Set(HeaderIfMatch, "1:1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusPreconditionFailed, rec.Code)
}

func TestPut_MalformedIfMatchReturns400(t *testing.T) {
	wrapper := &stubWrapper{}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader([]byte("body")))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	req.Header.Set(HeaderIfMatch, "not-valid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPut_MalformedIfMatchDoesNotEchoHeader(t *testing.T) {
	wrapper := &stubWrapper{}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader([]byte("body")))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	req.Header.Set(HeaderIfMatch, "secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "secret-token")
}

func TestPut_ReadErrorDoesNotEchoUnderlyingError(t *testing.T) {
	wrapper := &stubWrapper{}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, errorReader{err: errors.New("secret-token")})
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "secret-token")
}

func TestPut_BadInputDoesNotEchoWrapperError(t *testing.T) {
	wrapper := &stubWrapper{saveErr: fmt.Errorf("%w: secret-token", draftimap.ErrBadInput)}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	body := []byte("X-PHPanel-Draft-ID: " + id + "\r\n\r\nbody")
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader(body))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "secret-token")
}

func TestGet_RoutesToWrapper(t *testing.T) {
	wrapper := &stubWrapper{
		getBody:     []byte("RFC822 body"),
		getHashes:   []string{strings.Repeat("b", 64)},
		getRevision: draftimap.Revision{UIDValidity: 5, UID: 9},
	}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	id := uuid.NewString()
	req := newAuthedRequest(t, http.MethodGet, "/api/drafts/"+id, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "5:9", rec.Header().Get(HeaderDraftRevision))
	assert.Equal(t, []string{strings.Repeat("b", 64)}, rec.Header().Values(HeaderAttachmentSHA))
	assert.Equal(t, contentTypeRFC822, rec.Header().Get(HeaderContentType))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	got, err := io.ReadAll(rec.Result().Body)
	require.NoError(t, err)
	assert.Equal(t, "RFC822 body", string(got))
}

func TestGet_NotFoundReturns404(t *testing.T) {
	wrapper := &stubWrapper{getErr: draftimap.ErrNotFound}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	req := newAuthedRequest(t, http.MethodGet, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestDelete_NoContent(t *testing.T) {
	wrapper := &stubWrapper{}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	req := newAuthedRequest(t, http.MethodDelete, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code)
}

func TestDelete_NotFoundReturns404(t *testing.T) {
	wrapper := &stubWrapper{deleteErr: draftimap.ErrNotFound}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	req := newAuthedRequest(t, http.MethodDelete, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestMethodNotAllowed(t *testing.T) {
	h := mustHandler(t, &stubManager{wrapper: &stubWrapper{}})
	req := newAuthedRequest(t, http.MethodPatch, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, "PUT, GET, DELETE", rec.Header().Get("Allow"))
}

func TestMethodNotAllowedDoesNotResolveWrapper(t *testing.T) {
	manager := &stubManager{err: errors.New("dovecot unavailable")}
	h := mustHandler(t, manager)
	req := newAuthedRequest(t, http.MethodPatch, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Zero(t, manager.calls)
}

func TestManagerErrorReturns503(t *testing.T) {
	h := mustHandler(t, &stubManager{err: errors.New("dovecot unavailable")})
	req := newAuthedRequest(t, http.MethodGet, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestManagerNilWrapperReturns503(t *testing.T) {
	h := mustHandler(t, &stubManager{})
	req := newAuthedRequest(t, http.MethodGet, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	require.NotPanics(t, func() {
		h.ServeHTTP(rec, req)
	})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestUnavailableHandlerReturns503ForDraftMethods(t *testing.T) {
	h := NewUnavailable(nil)
	for _, method := range []string{http.MethodPut, http.MethodGet, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			req := newAuthedRequest(t, method, "/api/drafts/"+uuid.NewString(), nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		})
	}
}

func TestUnavailableHandlerPreservesRouteValidation(t *testing.T) {
	h := NewUnavailable(nil)
	req := newAuthedRequest(t, http.MethodPatch, "/api/drafts/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)

	req = newAuthedRequest(t, http.MethodGet, "/api/drafts/not-a-uuid", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestMetricsRecordRequestLatencyAndErrors(t *testing.T) {
	metrics := newDraftMetrics()
	reg := prometheus.NewRegistry()
	require.NoError(t, metrics.register(reg))

	wrapper := &stubWrapper{saveResp: draftimap.Revision{UIDValidity: 7, UID: 42}}
	h := mustHandler(t, &stubManager{wrapper: wrapper})
	h.metrics = metrics

	id := uuid.NewString()
	body := []byte("X-PHPanel-Draft-ID: " + id + "\r\n\r\nbody")
	req := newAuthedRequest(t, http.MethodPut, "/api/drafts/"+id, bytes.NewReader(body))
	req.Header.Set(HeaderContentType, contentTypeRFC822)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)

	req = newAuthedRequest(t, http.MethodPut, "/api/drafts/"+uuid.NewString(), strings.NewReader("body"))
	req.Header.Set(HeaderContentType, "text/plain")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	families, err := reg.Gather()
	require.NoError(t, err)
	assert.Equal(t, 1.0, counterValue(t, families, "webmail_agent_draft_errors_total", "reason", "bad_request"))
	assert.Equal(t, uint64(2), histogramCount(t, families, "webmail_agent_draft_request_seconds", "op", "put"))
}

// ---------------------------------------------------------------
// helpers

func mustHandler(t *testing.T, m *stubManager) *Handler {
	t.Helper()
	h, err := New(m, nil, 50<<20)
	require.NoError(t, err)
	return h
}

func newAuthedRequest(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	id := state.TenantIdentity{TenantID: "t-1", Username: "alice@example.com", HomeDir: "/home/alice", UID: 1001, GID: 1001}
	req = req.WithContext(backend.ContextWithAuth(req.Context(), id))
	return req
}

type stubManager struct {
	wrapper *stubWrapper
	err     error
	calls   int
}

func (s *stubManager) WrapperFor(_ context.Context, _ state.TenantIdentity) (Wrapper, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.wrapper, nil
}

type stubDraftIMAPDialer struct{}

func (stubDraftIMAPDialer) Dial(_ context.Context, _ string) (draftimap.Session, error) {
	return nil, errors.New("unexpected imap dial")
}

type stubWrapper struct {
	gotMailbox string
	gotSave    draftimap.SaveInput

	saveResp draftimap.Revision
	saveErr  error

	getBody     []byte
	getHashes   []string
	getRevision draftimap.Revision
	getErr      error

	deleteErr error
}

func (s *stubWrapper) Save(_ context.Context, mailbox string, in draftimap.SaveInput) (draftimap.Revision, error) {
	s.gotMailbox = mailbox
	s.gotSave = in
	return s.saveResp, s.saveErr
}

func (s *stubWrapper) Get(_ context.Context, mailbox, _ string) ([]byte, []string, draftimap.Revision, error) {
	s.gotMailbox = mailbox
	return s.getBody, s.getHashes, s.getRevision, s.getErr
}

func (s *stubWrapper) Delete(_ context.Context, mailbox, _ string) error {
	s.gotMailbox = mailbox
	return s.deleteErr
}

type errorReader struct {
	err error
}

func (r errorReader) Read(_ []byte) (int, error) {
	return 0, r.err
}

func counterValue(t *testing.T, families []*dto.MetricFamily, name, labelName, labelValue string) float64 {
	t.Helper()
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			if metricHasLabel(metric, labelName, labelValue) && metric.GetCounter() != nil {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func histogramCount(t *testing.T, families []*dto.MetricFamily, name, labelName, labelValue string) uint64 {
	t.Helper()
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			if metricHasLabel(metric, labelName, labelValue) && metric.GetHistogram() != nil {
				return metric.GetHistogram().GetSampleCount()
			}
		}
	}
	return 0
}

func metricHasLabel(metric *dto.Metric, name, value string) bool {
	for _, label := range metric.GetLabel() {
		if label.GetName() == name && label.GetValue() == value {
			return true
		}
	}
	return false
}
