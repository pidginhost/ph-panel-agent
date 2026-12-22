package acme

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
)

const throttleBucket = "acme_throttle"

var errThrottled = errors.New("ACME rate limit")

// IsRateLimited distinguishes provider quotas from failed domain validation.
// A refused order must not generate a fresh order for each of its names.
func IsRateLimited(err error) bool {
	if errors.Is(err, errThrottled) {
		return true
	}
	p, ok := errors.AsType[*legoacme.ProblemDetails](err)
	return ok && (p.HTTPStatus == http.StatusTooManyRequests || p.Type == legoacme.RateLimitedErrorType)
}

func retryDeadline(now time.Time, value string) time.Time {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil && seconds > 0 {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return date
	}
	return now.Add(15 * time.Minute)
}

func (c *Client) throttleKey(email string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(c.caDir+"\x00"+email)))
}

func (c *Client) checkThrottle(email string) error {
	data, err := c.accountStore.store.Get(throttleBucket, c.throttleKey(email))
	if err != nil {
		return fmt.Errorf("%w: read retry deadline: %w", errThrottled, err)
	}
	if data == nil {
		return nil
	}
	until, err := time.Parse(time.RFC3339Nano, string(data))
	if err != nil {
		return fmt.Errorf("%w: parse retry deadline: %w", errThrottled, err)
	}
	if time.Now().Before(until) {
		return fmt.Errorf("%w: retry after %s", errThrottled, data)
	}
	return nil
}

// lego retries 429 inside a signed POST, sleeping with the issuer locked.
// Return a transport error instead and let the next reconcile resume.
type throttleTransport struct {
	base   http.RoundTripper
	client *Client
	email  string
}

func (tr throttleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := tr.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusTooManyRequests {
		return resp, err
	}
	_ = resp.Body.Close()
	until := retryDeadline(time.Now(), resp.Header.Get("Retry-After")).UTC().Format(time.RFC3339Nano)
	if err := tr.client.accountStore.store.Set(throttleBucket, tr.client.throttleKey(tr.email), []byte(until)); err != nil {
		return nil, fmt.Errorf("%w: persist retry deadline %s: %w", errThrottled, until, err)
	}
	return nil, fmt.Errorf("%w: retry after %s", errThrottled, until)
}
