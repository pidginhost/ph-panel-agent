package backend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDAVBodyLength(t *testing.T) {
	ctx, b, _, _ := davDirs(t)
	id, err := AuthFromContext(ctx)
	require.NoError(t, err)
	tenant := b.tenant(id)
	for _, tc := range []struct {
		name   string
		length int64
		want   int
	}{
		{"zero", 0, http.StatusRequestEntityTooLarge},
		{"understated", 2, http.StatusRequestEntityTooLarge},
		{"truncated", int64(len(etagPropFind)) + 1, http.StatusBadRequest},
		{"oversized declaration", maxXMLBodyBytes + 1, http.StatusRequestEntityTooLarge},
		{"unknown", -1, http.StatusOK},
		{"exact", int64(len(etagPropFind)), http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.NewReader(etagPropFind)
			r := httptest.NewRequestWithContext(ctx, "PROPFIND", limitsCalendarURL, body)
			r.ContentLength = tc.length
			w := httptest.NewRecorder()
			b.LimitRequests(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				require.Equal(t, http.StatusOK, tc.want, "invalid body reached handler")
				size := tc.length
				if size < 0 {
					size = maxXMLBodyBytes
				}
				assert.Equal(t, size*decodedBytesPerByte, tenant.readBytes.Load())
			})).ServeHTTP(w, r)
			assert.Equal(t, tc.want, w.Code)
			assert.Zero(t, tenant.readBytes.Load())
			if tc.want == http.StatusRequestEntityTooLarge {
				read := int64(len(etagPropFind) - body.Len())
				if tc.length > maxXMLBodyBytes {
					assert.Zero(t, read)
				} else {
					assert.LessOrEqual(t, read, tc.length+1)
				}
			}
		})
	}
}
