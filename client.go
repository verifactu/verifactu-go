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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Version is the SDK version.
const Version = "0.1.1"

// DefaultBaseURL is the production API. The SDK appends /v1/... to it.
const DefaultBaseURL = "https://api.verifactu.com"

// Client talks to the API. It is safe for concurrent use.
type Client struct {
	apiKey      string
	baseURL     string
	maxRetries  int
	httpClient  *http.Client
	timeout     time.Duration // 0 = keep the HTTP client's own timeout
	backoffBase time.Duration
}

// String never shows the API key.
func (c Client) String() string { return "verifactu.Client{baseURL: " + c.baseURL + "}" }

// GoString never shows the API key.
func (c Client) GoString() string { return c.String() }

// Option configures NewClient.
type Option func(*Client)

// WithBaseURL sets the API base URL, without /v1.
func WithBaseURL(u string) Option { return func(c *Client) { c.baseURL = strings.TrimRight(u, "/") } }

// WithTimeout sets the timeout of each HTTP attempt (default 30 s). It is
// applied to a private copy of the HTTP client, after all options, so the
// order of options does not matter and a client given to WithHTTPClient is
// never modified.
func WithTimeout(d time.Duration) Option { return func(c *Client) { c.timeout = d } }

// WithMaxRetries sets the maximum number of retries (default 2).
func WithMaxRetries(n int) Option { return func(c *Client) { c.maxRetries = n } }

// WithHTTPClient replaces the HTTP client. The SDK works on a copy, so the
// caller's client is never modified. The SDK never follows redirects on its
// own default client; a client given here keeps its own CheckRedirect, so set
// CheckRedirect to return http.ErrUseLastResponse on it, otherwise a redirect
// would carry the API key to another host.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		cp := *h
		c.httpClient = &cp
	}
}

// NewClient builds a client. If apiKey is empty, VERIFACTU_API_KEY is used.
func NewClient(apiKey string, opts ...Option) *Client {
	if apiKey == "" {
		apiKey = os.Getenv("VERIFACTU_API_KEY")
	}
	c := &Client{
		apiKey:      apiKey,
		baseURL:     DefaultBaseURL,
		maxRetries:  2,
		httpClient:  &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect},
		backoffBase: 500 * time.Millisecond,
	}
	for _, o := range opts {
		o(c)
	}
	if c.timeout > 0 {
		c.httpClient.Timeout = c.timeout
	}
	return c
}

// noRedirect makes the HTTP client return a 3xx response as it is.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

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

	transportFailed := false // the previous attempt ended without a usable response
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
			if ctx.Err() != nil || attempt >= c.maxRetries || !retryableTransport(err) {
				return nil, &Error{Kind: KindConnection, Detail: "request failed", Cause: err}
			}
			if serr := sleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, &Error{Kind: KindConnection, Detail: "request failed", Cause: serr}
			}
			transportFailed = true
			continue
		}

		var apiErr *Error
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			apiErr = newAPIError(resp, raw)
			// A DELETE whose earlier attempt may have been processed: a 404 now means it was.
			if method == http.MethodDelete && transportFailed && resp.StatusCode == 404 {
				return &Response{Status: 204, RequestID: apiErr.RequestID, Header: resp.Header}, nil
			}
			if shouldRetry(resp.StatusCode, apiErr.Code) && attempt < c.maxRetries {
				delay := c.backoff(attempt)
				if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
					delay = time.Duration(ra) * time.Second
				}
				// Waiting past the context deadline would only hide this error.
				if dl, ok := ctx.Deadline(); ok && time.Now().Add(delay).After(dl) {
					return nil, apiErr
				}
				if serr := sleepCtx(ctx, delay); serr != nil {
					return nil, &Error{Kind: KindConnection, Detail: "request cancelled", Cause: serr}
				}
				transportFailed = false
				continue
			}
			return nil, apiErr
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

// shouldRetryStatus: 429 and 503 are always retried.
func shouldRetryStatus(status int) bool { return status == 429 || status == 503 }

// shouldRetry adds 409 vf.idempotency.in_progress: the first attempt with the
// same key is still running.
func shouldRetry(status int, code string) bool {
	return shouldRetryStatus(status) || (status == 409 && code == "vf.idempotency.in_progress")
}

// retryableTransport reports whether a transport error may mean the request
// did not arrive (refused, reset, timeout, EOF). Certificate errors and bad
// URLs are final.
func retryableTransport(err error) bool {
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &invalidCert) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var nerr net.Error
	return errors.As(err, &nerr) && nerr.Timeout()
}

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

// maxBackoff caps the exponential wait before jitter.
const maxBackoff = 30 * time.Second

func (c *Client) backoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	d := float64(c.backoffBase) * math.Pow(2, float64(attempt))
	if d > float64(maxBackoff) {
		d = float64(maxBackoff)
	}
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

// esc percent-encodes an id as one path segment. An empty id, "." or ".."
// is an argument error: it would change the path.
func esc(id string) (string, error) {
	if id == "" || id == "." || id == ".." {
		return "", &Error{Kind: KindArgument, Detail: fmt.Sprintf("invalid id %q", id)}
	}
	return url.PathEscape(id), nil
}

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
	p, err := esc(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "GET", "/issuers/"+p, nil, nil, nil)
}

// UpdateIssuer calls PATCH /v1/issuers/{id}.
func (c *Client) UpdateIssuer(ctx context.Context, id string, body any) (*Response, error) {
	p, err := esc(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "PATCH", "/issuers/"+p, nil, body, nil)
}

// Records

// CreateRecords calls POST /v1/issuers/{id}/records.
func (c *Client) CreateRecords(ctx context.Context, issuerID string, body any, opts ...CallOption) (*Response, error) {
	p, err := esc(issuerID)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "POST", "/issuers/"+p+"/records", nil, body, opts)
}

// ListRecords calls GET /v1/issuers/{id}/records (params: status, invoice_number, cursor, limit, ...).
func (c *Client) ListRecords(ctx context.Context, issuerID string, params Params) (*Response, error) {
	p, err := esc(issuerID)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "GET", "/issuers/"+p+"/records", params, nil, nil)
}

// GetRecord calls GET /v1/records/{id}.
func (c *Client) GetRecord(ctx context.Context, id string) (*Response, error) {
	p, err := esc(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "GET", "/records/"+p, nil, nil, nil)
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

// DeleteWebhook calls DELETE /v1/webhooks/{id}. Response.Data is nil. If a retry
// after a transport error gets 404, the first attempt was processed and the
// call succeeds with Status 204.
func (c *Client) DeleteWebhook(ctx context.Context, id string) (*Response, error) {
	p, err := esc(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "DELETE", "/webhooks/"+p, nil, nil, nil)
}

// ListDeliveries calls GET /v1/webhooks/{id}/deliveries.
func (c *Client) ListDeliveries(ctx context.Context, webhookID string, params Params) (*Response, error) {
	p, err := esc(webhookID)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "GET", "/webhooks/"+p+"/deliveries", params, nil, nil)
}

// Redeliver calls POST /v1/webhooks/deliveries/{id}/redeliver.
func (c *Client) Redeliver(ctx context.Context, deliveryID string, opts ...CallOption) (*Response, error) {
	p, err := esc(deliveryID)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "POST", "/webhooks/deliveries/"+p+"/redeliver", nil, nil, opts)
}

// Usage

// GetUsage calls GET /v1/usage (params: from, to required; issuer_id).
func (c *Client) GetUsage(ctx context.Context, params Params) (*Response, error) {
	return c.do(ctx, "GET", "/usage", params, nil, nil)
}
