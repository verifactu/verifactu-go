package verifactu

import (
	"errors"
	"fmt"
	"strings"
)

// Kind classifies an Error.
type Kind string

// Error kinds.
const (
	KindAuthentication Kind = "authentication" // 401
	KindPermission     Kind = "permission"     // 403
	KindNotFound       Kind = "not_found"      // 404
	KindConflict       Kind = "conflict"       // 409
	KindValidation     Kind = "validation"     // 400, 422
	KindRateLimit      Kind = "rate_limit"     // 429
	KindServer         Kind = "server"         // 5xx
	KindAPI            Kind = "api"            // any other non-2xx
	KindConnection     Kind = "connection"     // network failure after the last retry
	KindSignature      Kind = "signature"      // webhook signature check failed
	KindArgument       Kind = "argument"       // invalid argument, no request was sent
)

// FieldError is one invalid field reported by the API.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error is the only error type the SDK returns for API, network and
// signature failures. Use errors.As, or the Is* helpers.
type Error struct {
	Kind       Kind
	Status     int // HTTP status, 0 for connection and signature errors
	Code       string
	Title      string
	Detail     string
	Errors     []FieldError
	RequestID  string
	RetryAfter int    // seconds, 0 if the header was absent
	Body       []byte // raw response body
	Cause      error  // underlying error for connection errors
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("verifactu: ")
	if e.Status != 0 {
		fmt.Fprintf(&b, "%d ", e.Status)
	}
	if e.Code != "" {
		b.WriteString(e.Code)
		b.WriteString(": ")
	}
	switch {
	case e.Title != "" && e.Detail != "":
		b.WriteString(e.Title + ": " + e.Detail)
	case e.Title != "":
		b.WriteString(e.Title)
	case e.Detail != "":
		b.WriteString(e.Detail)
	default:
		b.WriteString(string(e.Kind))
	}
	if e.Cause != nil {
		b.WriteString(": " + e.Cause.Error())
	}
	if e.RequestID != "" {
		b.WriteString(" (request " + e.RequestID + ")")
	}
	return b.String()
}

// Unwrap returns the underlying cause of a connection error.
func (e *Error) Unwrap() error { return e.Cause }

func kindForStatus(status int) Kind {
	switch {
	case status == 401:
		return KindAuthentication
	case status == 403:
		return KindPermission
	case status == 404:
		return KindNotFound
	case status == 409:
		return KindConflict
	case status == 400 || status == 422:
		return KindValidation
	case status == 429:
		return KindRateLimit
	case status >= 500:
		return KindServer
	}
	return KindAPI
}

func hasKind(err error, k Kind) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == k
}

// IsAuthentication reports whether err is a 401 error.
func IsAuthentication(err error) bool { return hasKind(err, KindAuthentication) }

// IsPermission reports whether err is a 403 error.
func IsPermission(err error) bool { return hasKind(err, KindPermission) }

// IsNotFound reports whether err is a 404 error.
func IsNotFound(err error) bool { return hasKind(err, KindNotFound) }

// IsConflict reports whether err is a 409 error.
func IsConflict(err error) bool { return hasKind(err, KindConflict) }

// IsValidation reports whether err is a 400 or 422 error.
func IsValidation(err error) bool { return hasKind(err, KindValidation) }

// IsRateLimit reports whether err is a 429 error.
func IsRateLimit(err error) bool { return hasKind(err, KindRateLimit) }

// IsServer reports whether err is a 5xx error.
func IsServer(err error) bool { return hasKind(err, KindServer) }

// IsConnection reports whether err is a network failure.
func IsConnection(err error) bool { return hasKind(err, KindConnection) }

// IsArgument reports whether err is an invalid-argument error (no request was sent).
func IsArgument(err error) bool { return hasKind(err, KindArgument) }

// IsSignature reports whether err is a webhook signature failure.
func IsSignature(err error) bool { return hasKind(err, KindSignature) }

// Code returns the "vf.…" code of err, or "" if err is not an *Error or has
// no API code (connection, signature and argument errors have none).
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
