// Package verifactu is a thin client for the verifactu.com API.
//
// Request bodies are any value that encodes to JSON (map[string]any,
// json.RawMessage, a struct). Responses are parsed JSON in Response.Data
// (map[string]any; numbers are float64). Field names are the API's
// snake_case names; nothing is dropped or renamed.
package verifactu

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Version is the SDK version.
const Version = "0.1.0"

// DefaultBaseURL is the production API. The SDK appends /v1/... to it.
const DefaultBaseURL = "https://api.verifactu.com"

// Client talks to the API. It is safe for concurrent use.
type Client struct {
	apiKey      string
	baseURL     string
	maxRetries  int
	httpClient  *http.Client
	backoffBase time.Duration
}

// Option configures NewClient.
type Option func(*Client)

// WithBaseURL sets the API base URL, without /v1.
func WithBaseURL(u string) Option { return func(c *Client) { c.baseURL = strings.TrimRight(u, "/") } }

// WithTimeout sets the timeout of each HTTP attempt (default 30 s).
func WithTimeout(d time.Duration) Option { return func(c *Client) { c.httpClient.Timeout = d } }

// WithMaxRetries sets the maximum number of retries (default 2).
func WithMaxRetries(n int) Option { return func(c *Client) { c.maxRetries = n } }

// WithHTTPClient replaces the HTTP client. A later WithTimeout changes its Timeout.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.httpClient = h } }

// NewClient builds a client. If apiKey is empty, VERIFACTU_API_KEY is used.
func NewClient(apiKey string, opts ...Option) *Client {
	if apiKey == "" {
		apiKey = os.Getenv("VERIFACTU_API_KEY")
	}
	c := &Client{
		apiKey:      apiKey,
		baseURL:     DefaultBaseURL,
		maxRetries:  2,
		httpClient:  &http.Client{Timeout: 30 * time.Second},
		backoffBase: 500 * time.Millisecond,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Response is the result of a successful call.
type Response struct {
	Data      map[string]any // parsed JSON body; nil when the body is empty (204)
	Status    int
	RequestID string // X-Request-Id
	Replayed  bool   // Idempotent-Replayed: true
	Header    http.Header
}

// CallOption tunes one call.
type CallOption func(*callConfig)

type callConfig struct{ idempotencyKey string }

// WithIdempotencyKey sets the Idempotency-Key of a POST. Without it the SDK
// generates a UUID v4 once per call and reuses it on every retry.
func WithIdempotencyKey(k string) CallOption {
	return func(c *callConfig) { c.idempotencyKey = k }
}

// Params are query parameters (cursor, limit, nif, status, from, to, ...).
// Values are formatted with fmt.Sprint; nil values are skipped.
type Params map[string]any

func (p Params) encode() string {
	keys := make([]string, 0, len(p))
	for k, v := range p {
		if v != nil {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	q := url.Values{}
	for _, k := range keys {
		q.Set(k, fmt.Sprint(p[k]))
	}
	return "?" + q.Encode()
}

func (c *Client) do(ctx context.Context, method, path string, query Params, body any, opts []CallOption) (*Response, error) {
	var cfg callConfig
	for _, o := range opts {
		o(&cfg)
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, fmt.Errorf("verifactu: encode request body: %w", err)
		}
	}
	if method == http.MethodPost && cfg.idempotencyKey == "" {
		cfg.idempotencyKey = newUUID()
	}
	target := c.baseURL + "/v1" + path + query.encode()

	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, rd)
		if err != nil {
			return nil, fmt.Errorf("verifactu: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "verifactu-go/"+Version)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if method == http.MethodPost {
			req.Header.Set("Idempotency-Key", cfg.idempotencyKey)
		}

		resp, err := c.httpClient.Do(req)
		var raw []byte
		if err == nil {
			raw, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if err != nil {
			if ctx.Err() != nil || attempt >= c.maxRetries {
				return nil, &Error{Kind: KindConnection, Detail: "request failed", Cause: err}
			}
			if serr := sleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, &Error{Kind: KindConnection, Detail: "request failed", Cause: serr}
			}
			continue
		}

		if shouldRetryStatus(resp.StatusCode) && attempt < c.maxRetries {
			delay := c.backoff(attempt)
			if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
				delay = time.Duration(ra) * time.Second
			}
			if serr := sleepCtx(ctx, delay); serr != nil {
				return nil, &Error{Kind: KindConnection, Detail: "request cancelled", Cause: serr}
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, newAPIError(resp, raw)
		}
		out := &Response{
			Status:    resp.StatusCode,
			RequestID: resp.Header.Get("X-Request-Id"),
			Replayed:  strings.EqualFold(resp.Header.Get("Idempotent-Replayed"), "true"),
			Header:    resp.Header,
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &out.Data); err != nil {
				return nil, &Error{Kind: KindAPI, Status: resp.StatusCode, Detail: "response is not a JSON object", RequestID: out.RequestID, Body: raw, Cause: err}
			}
		}
		return out, nil
	}
}

func newAPIError(resp *http.Response, raw []byte) *Error {
	e := &Error{Kind: kindForStatus(resp.StatusCode), Status: resp.StatusCode, Body: raw}
	var p struct {
		Title    string       `json:"title"`
		Detail   string       `json:"detail"`
		Instance string       `json:"instance"`
		Code     string       `json:"code"`
		Errors   []FieldError `json:"errors"`
	}
	if json.Unmarshal(raw, &p) == nil {
		e.Code, e.Title, e.Detail, e.Errors = p.Code, p.Title, p.Detail, p.Errors
	}
	e.RequestID = resp.Header.Get("X-Request-Id")
	if e.RequestID == "" {
		e.RequestID = strings.TrimPrefix(p.Instance, "/requests/")
	}
	if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
		e.RetryAfter = ra
	}
	return e
}

// shouldRetryStatus: only 429 and 503 are retried.
func shouldRetryStatus(status int) bool { return status == 429 || status == 503 }

// parseRetryAfter reads a Retry-After in seconds, capped at 60.
func parseRetryAfter(v string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0, false
	}
	if n > 60 {
		n = 60
	}
	return n, true
}

func (c *Client) backoff(attempt int) time.Duration {
	d := float64(c.backoffBase) * math.Pow(2, float64(attempt))
	return time.Duration(d * (1 + 0.25*mrand.Float64()))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func esc(id string) string { return url.PathEscape(id) }

// Issuers

// CreateIssuer calls POST /v1/issuers.
func (c *Client) CreateIssuer(ctx context.Context, body any, opts ...CallOption) (*Response, error) {
	return c.do(ctx, "POST", "/issuers", nil, body, opts)
}

// ListIssuers calls GET /v1/issuers (params: nif, cursor, limit, ...).
func (c *Client) ListIssuers(ctx context.Context, params Params) (*Response, error) {
	return c.do(ctx, "GET", "/issuers", params, nil, nil)
}

// GetIssuer calls GET /v1/issuers/{id}.
func (c *Client) GetIssuer(ctx context.Context, id string) (*Response, error) {
	return c.do(ctx, "GET", "/issuers/"+esc(id), nil, nil, nil)
}

// UpdateIssuer calls PATCH /v1/issuers/{id}.
func (c *Client) UpdateIssuer(ctx context.Context, id string, body any) (*Response, error) {
	return c.do(ctx, "PATCH", "/issuers/"+esc(id), nil, body, nil)
}

// Records

// CreateRecords calls POST /v1/issuers/{id}/records.
func (c *Client) CreateRecords(ctx context.Context, issuerID string, body any, opts ...CallOption) (*Response, error) {
	return c.do(ctx, "POST", "/issuers/"+esc(issuerID)+"/records", nil, body, opts)
}

// ListRecords calls GET /v1/issuers/{id}/records (params: status, invoice_number, cursor, limit, ...).
func (c *Client) ListRecords(ctx context.Context, issuerID string, params Params) (*Response, error) {
	return c.do(ctx, "GET", "/issuers/"+esc(issuerID)+"/records", params, nil, nil)
}

// GetRecord calls GET /v1/records/{id}.
func (c *Client) GetRecord(ctx context.Context, id string) (*Response, error) {
	return c.do(ctx, "GET", "/records/"+esc(id), nil, nil, nil)
}

// Webhooks

// CreateWebhook calls POST /v1/webhooks. The response carries the secret once.
func (c *Client) CreateWebhook(ctx context.Context, body any, opts ...CallOption) (*Response, error) {
	return c.do(ctx, "POST", "/webhooks", nil, body, opts)
}

// ListWebhooks calls GET /v1/webhooks.
func (c *Client) ListWebhooks(ctx context.Context, params Params) (*Response, error) {
	return c.do(ctx, "GET", "/webhooks", params, nil, nil)
}

// DeleteWebhook calls DELETE /v1/webhooks/{id}. Response.Data is nil.
func (c *Client) DeleteWebhook(ctx context.Context, id string) (*Response, error) {
	return c.do(ctx, "DELETE", "/webhooks/"+esc(id), nil, nil, nil)
}

// ListDeliveries calls GET /v1/webhooks/{id}/deliveries.
func (c *Client) ListDeliveries(ctx context.Context, webhookID string, params Params) (*Response, error) {
	return c.do(ctx, "GET", "/webhooks/"+esc(webhookID)+"/deliveries", params, nil, nil)
}

// Redeliver calls POST /v1/webhooks/deliveries/{id}/redeliver.
func (c *Client) Redeliver(ctx context.Context, deliveryID string, opts ...CallOption) (*Response, error) {
	return c.do(ctx, "POST", "/webhooks/deliveries/"+esc(deliveryID)+"/redeliver", nil, nil, opts)
}

// Usage

// GetUsage calls GET /v1/usage (params: from, to required; issuer_id).
func (c *Client) GetUsage(ctx context.Context, params Params) (*Response, error) {
	return c.do(ctx, "GET", "/usage", params, nil, nil)
}
