package solver_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
)

func TestCloudflareAddTXTRecord(t *testing.T) {
	const zoneID = "zone/123?scope=other"
	var gotBody map[string]any
	var gotPath string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/client/v4/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": zoneID, "name": "example.com"}},
			})
		case r.Method == "POST":
			gotPath = r.URL.EscapedPath()
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rec-456"},
			})
		}
	})

	cf := newTestCloudflare(handler)
	err := cf.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "challenge-value")
	require.NoError(t, err)
	assert.Equal(t, "TXT", gotBody["type"])
	assert.Equal(t, "_acme-challenge.example.com", gotBody["name"])
	assert.Equal(t, "challenge-value", gotBody["content"])
	assert.Equal(t, "/client/v4/zones/"+url.PathEscape(zoneID)+"/dns_records", gotPath)
}

func TestCloudflareRemoveTXTRecord(t *testing.T) {
	const (
		zoneID   = "zone/123?scope=other"
		recordID = "record/456#fragment"
	)
	var requestPaths []string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/client/v4/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": zoneID, "name": "example.com"}},
			})
		case r.Method == "GET" && r.URL.Query().Get("type") == "TXT":
			requestPaths = append(requestPaths, r.URL.EscapedPath())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": recordID, "content": "challenge-value"},
					{"id": "rec-789", "content": "other-value"},
				},
			})
		case r.Method == "DELETE":
			requestPaths = append(requestPaths, r.URL.EscapedPath())
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		}
	})

	cf := newTestCloudflare(handler)
	err := cf.RemoveTXTRecord(context.Background(), "_acme-challenge.example.com.", "challenge-value")
	require.NoError(t, err)
	zonePath := "/client/v4/zones/" + url.PathEscape(zoneID) + "/dns_records"
	assert.Equal(t, []string{zonePath, zonePath + "/" + url.PathEscape(recordID)}, requestPaths)
}

func TestCloudflareName(t *testing.T) {
	cf := solver.NewCloudflare("token")
	assert.Equal(t, "cloudflare", cf.Name())
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newTestCloudflare(handler http.Handler) *solver.Cloudflare {
	return solver.NewCloudflare(
		"test-token",
		solver.WithCloudflareBaseURL("http://cloudflare.test"),
		solver.WithCloudflareHTTPClient(&http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Result(), nil
			}),
		}),
	)
}

// A misbehaving or hostile endpoint must not be able to make the agent
// buffer an unbounded response. Zone and record payloads are small, so the
// solver reads a bounded prefix and fails rather than growing the heap.
func TestCloudflareRejectsOversizedResponse(t *testing.T) {
	oversized := strings.Repeat("a", 2<<20)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"padding":"` + oversized + `"}`))
	})

	cf := newTestCloudflare(handler)
	err := cf.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "challenge-value")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response too large")
}

// Zone and record names go into the query string, so they must be escaped.
// An unescaped name lets a caller-supplied domain smuggle extra Cloudflare
// API parameters into the request.
func TestCloudflareEscapesQueryParameters(t *testing.T) {
	var zoneNames []string
	var recordNames []string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/client/v4/zones":
			zoneNames = append(zoneNames, r.URL.Query().Get("name"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "zone-123", "name": "example.com"}},
			})
		case r.Method == "GET" && r.URL.Query().Get("type") == "TXT":
			recordNames = append(recordNames, r.URL.Query().Get("name"))
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]any{}})
		}
	})

	cf := newTestCloudflare(handler)
	err := cf.RemoveTXTRecord(context.Background(), "_acme-challenge.a&per_page=1.example.com.", "challenge-value")
	require.NoError(t, err)

	require.NotEmpty(t, zoneNames)
	assert.Equal(t, "a&per_page=1.example.com", zoneNames[0])
	require.Len(t, recordNames, 1)
	assert.Equal(t, "_acme-challenge.a&per_page=1.example.com", recordNames[0])
}
