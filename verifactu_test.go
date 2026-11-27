package verifactu

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

type vector struct {
	Secret       string `json:"secret"`
	T            int64  `json:"t"`
	Body         string `json:"body"`
	Header       string `json:"header"`
	TamperedBody string `json:"tampered_body"`
	Tolerance    int    `json:"tolerance_seconds"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/webhook-signature-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifySignatureVector(t *testing.T) {
	v := loadVector(t)
	at := time.Unix(v.T, 0)
	ev, err := Verify([]byte(v.Body), v.Header, v.Secret, WithNow(at))
	if err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if ev["type"] != "record.accepted" {
		t.Fatalf("unexpected event: %v", ev)
	}
	cases := map[string]struct {
		body, header, secret string
		now                  time.Time
	}{
		"tampered body":    {v.TamperedBody, v.Header, v.Secret, at},
		"too old":          {v.Body, v.Header, v.Secret, at.Add(301 * time.Second)},
		"too new":          {v.Body, v.Header, v.Secret, at.Add(-301 * time.Second)},
		"wrong secret":     {v.Body, v.Header, "whsec_wrong", at},
		"malformed header": {v.Body, "garbage", v.Secret, at},
		"missing v1":       {v.Body, "t=1795776000", v.Secret, at},
	}
	for name, c := range cases {
		_, err := Verify([]byte(c.body), c.header, c.secret, WithNow(c.now))
		if !IsSignature(err) {
			t.Errorf("%s: want signature error, got %v", name, err)
		}
	}
	if _, err := Verify([]byte(v.Body), v.Header, v.Secret, WithNow(at.Add(300*time.Second))); err != nil {
		t.Errorf("t+300 must pass: %v", err)
	}
	// Several v1 values: any may match.
	if _, err := Verify([]byte(v.Body), "v1=00,"+v.Header, v.Secret, WithNow(at)); err != nil {
		t.Errorf("multiple v1: %v", err)
	}
}

func newTestClient(srv *httptest.Server, opts ...Option) *Client {
	c := NewClient("vf_test_key", append([]Option{WithBaseURL(srv.URL)}, opts...)...)
	c.backoffBase = time.Millisecond
	return c
}

func TestErrorMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(422)
		w.Write([]byte(`{"type":"https://x","title":"Invalid","status":422,"detail":"bad","instance":"/requests/req_9","code":"vf.request.invalid_field","errors":[{"field":"/nif","code":"vf.field.invalid","message":"nope"}]}`))
	}))
	defer srv.Close()
	_, err := newTestClient(srv).GetIssuer(context.Background(), "iss_1")
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("not an *Error: %v", err)
	}
	if e.Status != 422 || e.Code != "vf.request.invalid_field" || e.Title != "Invalid" || e.Detail != "bad" ||
		e.RequestID != "req_9" || len(e.Errors) != 1 || e.Errors[0].Field != "/nif" || !IsValidation(err) || len(e.Body) == 0 {
		t.Fatalf("bad mapping: %+v", e)
	}
}

func TestErrorKindsAndNonProblemBody(t *testing.T) {
	for status, check := range map[int]func(error) bool{
		401: IsAuthentication, 403: IsPermission, 404: IsNotFound, 409: IsConflict,
		400: IsValidation, 500: IsServer,
	} {
		st := status
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "req_h")
			w.WriteHeader(st)
			w.Write([]byte("<html>oops</html>"))
		}))
		_, err := newTestClient(srv).GetRecord(context.Background(), "rec_1")
		srv.Close()
		var e *Error
		if !errors.As(err, &e) || !check(err) || e.Code != "" || e.RequestID != "req_h" || e.Status != st {
			t.Errorf("status %d: %+v", st, err)
		}
	}
}

func TestRetryAfterParsing(t *testing.T) {
	cases := map[string]struct {
		n  int
		ok bool
	}{"3": {3, true}, "0": {0, true}, "120": {60, true}, "": {0, false}, "abc": {0, false}, "-1": {0, false}}
	for in, want := range cases {
		n, ok := parseRetryAfter(in)
		if n != want.n || ok != want.ok {
			t.Errorf("parseRetryAfter(%q) = %d,%v", in, n, ok)
		}
	}
	for status, want := range map[int]bool{429: true, 503: true, 500: false, 502: false, 400: false, 409: false, 200: false} {
		if shouldRetryStatus(status) != want {
			t.Errorf("shouldRetryStatus(%d) != %v", status, want)
		}
	}
}

func TestRetryReusesIdempotencyKey(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		n := len(keys)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer vf_test_key" || r.Header.Get("User-Agent") != "verifactu-go/"+Version ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("bad headers: %v", r.Header)
		}
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			w.Write([]byte(`{"title":"slow","status":429,"code":"vf.rate_limit.exceeded"}`))
			return
		}
		if n == 2 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("X-Request-Id", "req_ok")
		w.Header().Set("Idempotent-Replayed", "true")
		w.WriteHeader(201)
		w.Write([]byte(`{"id":"iss_1","new_field":"kept"}`))
	}))
	defer srv.Close()
	resp, err := newTestClient(srv).CreateIssuer(context.Background(), map[string]any{"nif": "89890001K"})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || keys[0] == "" || keys[0] != keys[1] || keys[1] != keys[2] {
		t.Fatalf("keys: %v", keys)
	}
	if !resp.Replayed || resp.RequestID != "req_ok" || resp.Data["new_field"] != "kept" || resp.Status != 201 {
		t.Fatalf("response: %+v", resp)
	}
	// A second call gets a different generated key; a given key is used as is.
	keys = nil
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		w.WriteHeader(201)
		w.Write([]byte(`{}`))
	}))
	defer srv2.Close()
	c := newTestClient(srv2)
	c.CreateIssuer(context.Background(), map[string]any{})
	c.CreateIssuer(context.Background(), map[string]any{})
	c.CreateIssuer(context.Background(), map[string]any{}, WithIdempotencyKey("mine"))
	if keys[0] == keys[1] || keys[2] != "mine" {
		t.Fatalf("keys: %v", keys)
	}
}

func TestNoRetryOn500AndGiveUp(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(500)
	}))
	defer srv.Close()
	if _, err := newTestClient(srv).GetUsage(context.Background(), Params{"from": "2026-11-01", "to": "2026-11-02"}); !IsServer(err) || calls != 1 {
		t.Fatalf("500: calls=%d err=%v", calls, err)
	}
	calls = 0
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(503)
	}))
	defer srv2.Close()
	if _, err := newTestClient(srv2, WithMaxRetries(2)).GetUsage(context.Background(), nil); !IsServer(err) || calls != 3 {
		t.Fatalf("503: calls=%d err=%v", calls, err)
	}
}

func TestConnectionErrorRetries(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // connection refused
	c := NewClient("k", WithBaseURL(url), WithMaxRetries(1))
	c.backoffBase = time.Millisecond
	_, err := c.GetIssuer(context.Background(), "x")
	if !IsConnection(err) {
		t.Fatalf("want connection error, got %v", err)
	}
}

func TestPagerAndQuery(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		switch r.URL.Query().Get("cursor") {
		case "":
			w.Write([]byte(`{"data":[{"id":"a"},{"id":"b"}],"next":"c2"}`))
		case "c2":
			w.Write([]byte(`{"data":[{"id":"c"}],"next":"c3"}`))
		default:
			w.Write([]byte(`{"data":[],"next":null}`))
		}
	}))
	defer srv.Close()
	p := newTestClient(srv).IterRecords("iss_1", Params{"limit": 2})
	var ids []string
	for p.Next(context.Background()) {
		ids = append(ids, p.Item()["id"].(string))
	}
	if p.Err() != nil || len(ids) != 3 || ids[2] != "c" {
		t.Fatalf("ids=%v err=%v", ids, p.Err())
	}
	if queries[0] != "limit=2" || queries[1] != "cursor=c2&limit=2" {
		t.Fatalf("queries: %v", queries)
	}
}

func TestEnvKeyAndEmptyBody(t *testing.T) {
	t.Setenv("VERIFACTU_API_KEY", "from_env")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer from_env" || r.Method != "DELETE" || r.URL.Path != "/v1/webhooks/wh_1" {
			t.Errorf("bad request: %v %s", r.Header, r.URL.Path)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	resp, err := NewClient("", WithBaseURL(srv.URL)).DeleteWebhook(context.Background(), "wh_1")
	if err != nil || resp.Status != 204 || resp.Data != nil {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestVerifyEmptySecret(t *testing.T) {
	v := loadVector(t)
	// An HMAC with an empty key must never be computed, even for a header that matches it.
	_, err := Verify([]byte(v.Body), v.Header, "", WithNow(time.Unix(v.T, 0)))
	if !IsSignature(err) {
		t.Fatalf("want signature error, got %v", err)
	}
}
