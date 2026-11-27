package verifactu

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// VerifyOption tunes Verify.
type VerifyOption func(*verifyConfig)

type verifyConfig struct {
	tolerance time.Duration
	now       time.Time
}

// WithTolerance sets the allowed clock difference (default 300 s).
func WithTolerance(d time.Duration) VerifyOption {
	return func(c *verifyConfig) { c.tolerance = d }
}

// WithNow sets the current time used for the tolerance check (default time.Now()).
func WithNow(t time.Time) VerifyOption {
	return func(c *verifyConfig) { c.now = t }
}

func sigError(detail string) *Error {
	return &Error{Kind: KindSignature, Code: "vf.webhook.invalid_signature", Title: "invalid webhook signature", Detail: detail}
}

// Verify checks the Verifactu-Signature header ("t=<unix>,v1=<hex>") of a
// webhook request against its raw body and returns the parsed event. It
// returns an *Error of kind KindSignature when the check fails. Pass the
// body exactly as received, before any JSON decoding.
func Verify(body []byte, header, secret string, opts ...VerifyOption) (map[string]any, error) {
	cfg := verifyConfig{tolerance: 300 * time.Second}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.now.IsZero() {
		cfg.now = time.Now()
	}
	if secret == "" {
		return nil, sigError("missing webhook secret")
	}
	var ts string
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			ts = v
		case "v1":
			sigs = append(sigs, v)
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(sigs) == 0 {
		return nil, sigError("malformed signature header")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	want := mac.Sum(nil)
	match := false
	for _, s := range sigs {
		got, err := hex.DecodeString(s)
		if err == nil && hmac.Equal(got, want) {
			match = true
		}
	}
	if !match {
		return nil, sigError("signature mismatch")
	}
	diff := cfg.now.Unix() - t
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > cfg.tolerance {
		return nil, sigError("timestamp outside the tolerance")
	}
	var event map[string]any
	if err := json.Unmarshal(body, &event); err != nil {
		return nil, sigError("body is not a JSON object")
	}
	return event, nil
}
