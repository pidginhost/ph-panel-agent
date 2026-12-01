package solver

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type cloudflareRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cloudflareRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// The solver is handed the agent's long-lived context (cmd/agent wires
// NewDNS01 with the process context), so it must impose its own timeout.
// Otherwise a hung response blocks certificate renewal until the agent
// restarts.
func TestNewCloudflareHasRequestTimeout(t *testing.T) {
	c := NewCloudflare("token")

	assert.Equal(t, cloudflareRequestTimeout, c.client.Timeout)
	assert.Positive(t, c.client.Timeout)
}

// An explicit client override still wins so tests and future callers can
// supply their own transport and a shorter deadline.
func TestWithCloudflareHTTPClientOverridesTheDefault(t *testing.T) {
	custom := &http.Client{Timeout: 3 * time.Second}

	c := NewCloudflare("token", WithCloudflareHTTPClient(custom))

	assert.Same(t, custom, c.client)
}

func TestCloudflareRequestTimeoutCannotBeDisabledByClientOverride(t *testing.T) {
	tests := []struct {
		name          string
		clientTimeout time.Duration
	}{
		{name: "zero timeout", clientTimeout: 0},
		{name: "negative timeout", clientTimeout: -time.Second},
		{name: "timeout longer than request bound", clientTimeout: 2 * cloudflareRequestTimeout},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				hasDeadline bool
				remaining   time.Duration
			)
			custom := &http.Client{
				Timeout: tt.clientTimeout,
				Transport: cloudflareRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					deadline, ok := req.Context().Deadline()
					hasDeadline = ok
					remaining = time.Until(deadline)
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       http.NoBody,
						Header:     make(http.Header),
						Request:    req,
					}, nil
				}),
			}
			c := NewCloudflare("token", WithCloudflareHTTPClient(custom))

			_, err := c.doRequest(context.Background(), http.MethodGet, "https://cloudflare.test", nil)
			require.NoError(t, err)
			assert.True(t, hasDeadline)
			assert.Positive(t, remaining)
			assert.LessOrEqual(t, remaining, cloudflareRequestTimeout)
		})
	}
}
