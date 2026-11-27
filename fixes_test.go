package verifactu

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInvalidIDsRejectedBeforeRequest(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	ctx := context.Background()
	for _, id := range []string{"", ".", ".."} {
		checks := map[string]func() error{
			"GetIssuer":      func() error { _, e := c.GetIssuer(ctx, id); return e },
			"UpdateIssuer":   func() error { _, e := c.UpdateIssuer(ctx, id, nil); return e },
			"CreateRecords":  func() error { _, e := c.CreateRecords(ctx, id, nil); return e },
			"ListRecords":    func() error { _, e := c.ListRecords(ctx, id, nil); return e },
			"GetRecord":      func() error { _, e := c.GetRecord(ctx, id); return e },
			"DeleteWebhook":  func() error { _, e := c.DeleteWebhook(ctx, id); return e },
			"ListDeliveries": func() error { _, e := c.ListDeliveries(ctx, id, nil); return e },
			"Redeliver":      func() error { _, e := c.Redeliver(ctx, id); return e },
			"IterRecords": func() error {
				p := c.IterRecords(id, nil)
				p.Next(ctx)
				return p.Err()
			},
			"IterDeliveries": func() error {
				p := c.IterDeliveries(id, nil)
				p.Next(ctx)
				return p.Err()
			},
		}
		for name, f := range checks {
			if err := f(); !IsArgument(err) || Code(err) != "" {
				t.Errorf("%s(%q): want argument error, got %v", name, id, err)
			}
		}
	}
	if n := atomic.LoadInt32(&calls); n != 0 {
		t.Fatalf("%d requests sent", n)
	}
}

func TestIDPercentEncodedAsOneSegment(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.EscapedPath()
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if _, err := newTestClient(srv).GetIssuer(context.Background(), "a/b?c#d%e"); err != nil {
		t.Fatal(err)
	}
	if got != "/v1/issuers/a%2Fb%3Fc%23d%25e" {
		t.Fatalf("path %q", got)
	}
}

func TestWebhookSignatureErrorHasNoCode(t *testing.T) {
	v := loadVector(t)
	_, err := Verify([]byte(v.TamperedBody), v.Header, v.Secret, WithNow(time.Unix(v.T, 0)))
	var e *Error
	if !IsSignature(err) || Code(err) != "" || !asError(err, &e) || e.Kind != KindSignature || strings.Contains(e.Error(), "vf.") {
		t.Fatalf("got %v", err)
	}
}

func asError(err error, e **Error) bool {
	x, ok := err.(*Error)
	*e = x
	return ok
}

func TestNeverFollowsRedirects(t *testing.T) {
	var otherAuth atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherAuth.Store(r.Header.Get("Authorization"))
		w.Write([]byte(`{}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer srv.Close()
	_, err := newTestClient(srv).GetIssuer(context.Background(), "iss_1")
	var e *Error
	if !asError(err, &e) || e.Status != 302 || e.Kind != KindAPI {
		t.Fatalf("want 302 error, got %v", err)
	}
	if otherAuth.Load() != nil {
		t.Fatal("redirect was followed")
	}
}

func TestClientStringNeverShowsKey(t *testing.T) {
	c := NewClient("vf_test_SECRETKEY123")
	for _, s := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%v", *c), fmt.Sprintf("%s", c)} {
		if strings.Contains(s, "SECRETKEY123") {
			t.Fatalf("key printed: %s", s)
		}
	}
}

func TestWithTimeoutDoesNotMutateCallerClient(t *testing.T) {
	h := &http.Client{}
	c := NewClient("k", WithTimeout(5*time.Second), WithHTTPClient(h))
	if h.Timeout != 0 {
		t.Fatalf("caller client mutated: %v", h.Timeout)
	}
	if c.httpClient.Timeout != 5*time.Second {
		t.Fatalf("timeout ignored when set before WithHTTPClient: %v", c.httpClient.Timeout)
	}
	c2 := NewClient("k", WithHTTPClient(h), WithTimeout(7*time.Second))
	if h.Timeout != 0 || c2.httpClient.Timeout != 7*time.Second {
		t.Fatalf("h=%v c2=%v", h.Timeout, c2.httpClient.Timeout)
	}
	if d := NewClient("k", WithHTTPClient(&http.Client{Timeout: 3 * time.Second})).httpClient.Timeout; d != 3*time.Second {
		t.Fatalf("own timeout lost: %v", d)
	}
	if http.DefaultClient.Timeout != 0 {
		t.Fatal("default client mutated")
	}
	NewClient("k", WithHTTPClient(http.DefaultClient), WithTimeout(time.Second))
	if http.DefaultClient.Timeout != 0 {
		t.Fatal("default client mutated")
	}
}

func TestBackoffCapped(t *testing.T) {
	c := NewClient("k")
	for _, a := range []int{0, 1, 6, 7, 30, 40, 1000} {
		d := c.backoff(a)
		if d <= 0 || d > time.Duration(float64(maxBackoff)*1.25)+time.Millisecond {
			t.Errorf("backoff(%d) = %v", a, d)
		}
	}
}

func TestRetryOnIdempotencyInProgress(t *testing.T) {
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if len(keys) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(409)
			w.Write([]byte(`{"title":"busy","status":409,"code":"vf.idempotency.in_progress"}`))
			return
		}
		w.WriteHeader(201)
		w.Write([]byte(`{"id":"x"}`))
	}))
	defer srv.Close()
	if _, err := newTestClient(srv).CreateIssuer(context.Background(), map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != keys[1] {
		t.Fatalf("keys %v", keys)
	}
	// Any other 409 is final.
	calls := 0
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(409)
		w.Write([]byte(`{"code":"vf.idempotency.key_reused"}`))
	}))
	defer srv2.Close()
	if _, err := newTestClient(srv2).CreateIssuer(context.Background(), map[string]any{}); !IsConflict(err) || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestDeadlineShorterThanRetryAfterKeepsRateLimitError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(429)
		w.Write([]byte(`{"code":"vf.limit.records_per_day"}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := newTestClient(srv).GetUsage(ctx, nil)
	if !IsRateLimit(err) || Code(err) != "vf.limit.records_per_day" || time.Since(start) > time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
	var e *Error
	if asError(err, &e) && e.RetryAfter != 60 {
		t.Fatalf("retry after %d", e.RetryAfter)
	}
}

func TestCertificateErrorNotRetried(t *testing.T) {
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
	}))
	defer srv.Close()
	c := NewClient("k", WithBaseURL(srv.URL), WithMaxRetries(3)) // default client does not trust the test CA
	c.backoffBase = time.Millisecond
	start := time.Now()
	_, err := c.GetIssuer(context.Background(), "x")
	if !IsConnection(err) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
	if retryableTransport(err.(*Error).Cause) {
		t.Fatal("certificate error must not be retryable")
	}
	// Invalid scheme: final too.
	c = NewClient("k", WithBaseURL("ftp://example.invalid"), WithMaxRetries(3))
	c.backoffBase = time.Hour
	start = time.Now()
	if _, err = c.GetIssuer(context.Background(), "x"); !IsConnection(err) || time.Since(start) > time.Second {
		t.Fatalf("scheme: %v after %v", err, time.Since(start))
	}
}

func TestDeleteRetried404IsSuccess(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			// Processed, but the connection dies before the response.
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		w.WriteHeader(404)
		w.Write([]byte(`{"code":"vf.resource.not_found"}`))
	}))
	defer srv.Close()
	resp, err := newTestClient(srv).DeleteWebhook(context.Background(), "wh_1")
	if err != nil || resp.Status != 204 || resp.Data != nil || calls != 2 {
		t.Fatalf("resp=%+v err=%v calls=%d", resp, err, calls)
	}
	// A plain 404 on the first attempt stays an error.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer srv2.Close()
	if _, err := newTestClient(srv2).DeleteWebhook(context.Background(), "wh_1"); !IsNotFound(err) {
		t.Fatalf("err=%v", err)
	}
}

func TestReadmeQuickStartBodiesInREADME(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"recipients"`, `"nif": "89890002E"`, `"tax": "01"`, `"customer-1042"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("README quick start lacks %s", want)
		}
	}
}
