package solver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const defaultCFBaseURL = "https://api.cloudflare.com"

// cloudflareRequestTimeout bounds a single Cloudflare API call. The solver
// is constructed with the agent's process context, so nothing else would
// ever cancel a stalled request and certificate renewal would block until
// the agent restarts.
const cloudflareRequestTimeout = 30 * time.Second

// maxCloudflareResponseBytes bounds how much of a response the solver
// buffers. Zone and DNS-record payloads are a few kilobytes; anything
// larger is a broken or hostile endpoint, not data worth reading.
const maxCloudflareResponseBytes = 1 << 20

// Cloudflare implements DNSProvider using the Cloudflare REST API.
type Cloudflare struct {
	apiToken string
	baseURL  string
	client   *http.Client
	mu       sync.Mutex
	zoneIDs  map[string]string // domain -> zone ID cache
}

// CloudflareOption configures the Cloudflare solver.
type CloudflareOption func(*Cloudflare)

// WithCloudflareBaseURL overrides the API base URL (for testing).
func WithCloudflareBaseURL(url string) CloudflareOption {
	return func(c *Cloudflare) { c.baseURL = url }
}

// WithCloudflareHTTPClient overrides the API HTTP client (for testing).
func WithCloudflareHTTPClient(client *http.Client) CloudflareOption {
	return func(c *Cloudflare) {
		if client != nil {
			c.client = client
		}
	}
}

// NewCloudflare returns a Cloudflare DNS-01 solver.
func NewCloudflare(apiToken string, opts ...CloudflareOption) *Cloudflare {
	c := &Cloudflare{
		apiToken: apiToken,
		baseURL:  defaultCFBaseURL,
		client:   &http.Client{Timeout: cloudflareRequestTimeout},
		zoneIDs:  make(map[string]string),
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Name returns "cloudflare".
func (c *Cloudflare) Name() string { return "cloudflare" }

// AddTXTRecord creates a TXT record at the given FQDN.
func (c *Cloudflare) AddTXTRecord(ctx context.Context, fqdn, value string) error {
	name := strings.TrimRight(fqdn, ".")
	zone, err := c.findZone(ctx, name)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": value,
		"ttl":     300,
	})
	endpoint := fmt.Sprintf("%s/client/v4/zones/%s/dns_records", c.baseURL, url.PathEscape(zone))
	_, err = c.doRequest(ctx, "POST", endpoint, body)
	return err
}

// RemoveTXTRecord deletes the matching TXT record at the given FQDN.
func (c *Cloudflare) RemoveTXTRecord(ctx context.Context, fqdn, value string) error {
	name := strings.TrimRight(fqdn, ".")
	zone, err := c.findZone(ctx, name)
	if err != nil {
		return err
	}

	// Find the record ID
	endpoint := fmt.Sprintf("%s/client/v4/zones/%s/dns_records?type=TXT&name=%s",
		c.baseURL, url.PathEscape(zone), url.QueryEscape(name))
	respBody, err := c.doRequest(ctx, "GET", endpoint, nil)
	if err != nil {
		return err
	}
	var listResp struct {
		Result []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &listResp); err != nil {
		return fmt.Errorf("parse record list: %w", err)
	}
	for _, rec := range listResp.Result {
		if rec.Content != value {
			continue // only delete the record matching this challenge
		}
		delURL := fmt.Sprintf("%s/client/v4/zones/%s/dns_records/%s",
			c.baseURL, url.PathEscape(zone), url.PathEscape(rec.ID))
		if _, err := c.doRequest(ctx, "DELETE", delURL, nil); err != nil {
			return err
		}
	}
	return nil
}

// findZone looks up the Cloudflare zone ID for a domain.
func (c *Cloudflare) findZone(ctx context.Context, name string) (string, error) {
	// Strip _acme-challenge prefix if present
	domain := strings.TrimPrefix(name, "_acme-challenge.")

	c.mu.Lock()
	if id, ok := c.zoneIDs[domain]; ok {
		c.mu.Unlock()
		return id, nil
	}
	c.mu.Unlock()

	// Try progressively shorter domain suffixes
	parts := strings.Split(domain, ".")
	for i := range len(parts) - 1 {
		candidate := strings.Join(parts[i:], ".")
		endpoint := fmt.Sprintf("%s/client/v4/zones?name=%s", c.baseURL, url.QueryEscape(candidate))
		body, err := c.doRequest(ctx, "GET", endpoint, nil)
		if err != nil {
			return "", err
		}
		var resp struct {
			Result []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return "", fmt.Errorf("parse zone list: %w", err)
		}
		if len(resp.Result) > 0 {
			c.mu.Lock()
			c.zoneIDs[domain] = resp.Result[0].ID
			c.mu.Unlock()
			return resp.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("no Cloudflare zone found for %s", domain)
}

func (c *Cloudflare) doRequest(ctx context.Context, method, endpoint string, body []byte) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	// Keep the bound even when callers inject a client with no timeout or a
	// timeout longer than the solver permits.
	requestCtx, cancel := context.WithTimeout(req.Context(), cloudflareRequestTimeout)
	defer cancel()
	req = req.WithContext(requestCtx)
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// One extra byte distinguishes an oversized payload from one whose size
	// is exactly the permitted maximum.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudflareResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(respBody) > maxCloudflareResponseBytes {
		return nil, fmt.Errorf("cloudflare API %s %s: response too large (over %d bytes)",
			method, endpoint, maxCloudflareResponseBytes)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("cloudflare API %s %s: %d %s", method, endpoint, resp.StatusCode, string(respBody))
	}
	return respBody, nil
}
