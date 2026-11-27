# verifactu-go

Go client for the verifactu.com API. Standard library only, Go 1.21+.

## Install

Not yet published to a registry; install from GitHub:

```
go get github.com/verifactu/verifactu-go@main
```

## Quick start

```go
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/verifactu/verifactu-go"
)

func main() {
	ctx := context.Background()
	// Key from the argument, or from VERIFACTU_API_KEY if empty.
	// Keys starting with vf_test_ work against the AEAT test environment.
	client := verifactu.NewClient("vf_test_...")

	issuer, err := client.CreateIssuer(ctx, map[string]any{
		"nif": "89890001K", "legal_name": "Tienda Ejemplo SL",
		"reference": "customer-1042", "issuance_model": "own",
	})
	if err != nil {
		panic(err)
	}
	issuerID := issuer.Data["id"].(string)

	res, err := client.CreateRecords(ctx, issuerID, map[string]any{"records": []any{
		map[string]any{
			"operation": "registration", "reference": "order-5531",
			"invoice_number": "A-2026-0001", "issue_date": "2026-11-27",
			"invoice_type": "F1", "description": "Venta de material de oficina",
			"recipients": []any{map[string]any{"name": "Cliente Ejemplo SL", "nif": "89890002E"}},
			"lines": []any{map[string]any{
				"regime_key": "01", "tax": "01", "qualification": "S1", "tax_rate": "21", "base": "100.00",
			}},
			"total_tax_amount": "21.00", "total_amount": "121.00",
		},
	}})
	if err != nil {
		panic(err)
	}
	rec := res.Data["records"].([]any)[0].(map[string]any)
	fmt.Println(rec["hash"], rec["qr"].(map[string]any)["url"])

	// Webhook receiver: verify the raw body.
	http.HandleFunc("/hooks/verifactu", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		event, err := verifactu.Verify(body, r.Header.Get("Verifactu-Signature"), "whsec_...")
		if err != nil {
			http.Error(w, "bad signature", http.StatusBadRequest)
			return
		}
		fmt.Println(event["type"])
	})
}
```

Bodies are anything that encodes to JSON (`map[string]any`, `json.RawMessage`, structs). Every method returns
`*verifactu.Response`: `Data` is the parsed JSON object (`map[string]any`, numbers are `float64`), plus `Status`,
`RequestID` (`X-Request-Id`), `Replayed` (`Idempotent-Replayed`) and `Header`. Field names are the API's `snake_case`;
unknown fields pass through untouched.

Options: `WithBaseURL`, `WithTimeout` (default 30 s), `WithMaxRetries` (default 2), `WithHTTPClient`.
`WithHTTPClient` works on a copy of your client (it is never modified, and the order of options does not matter).

Redirects are never followed: the SDK's own client returns a 3xx as an error, so the key never goes to another host.
A client you pass keeps its own `CheckRedirect`: set it to return `http.ErrUseLastResponse`. Printing a client
(`%v`, `%+v`, `%#v`) never shows the API key.

Ids that go into a path are percent-encoded as one segment; an empty id, `.` or `..` returns a `KindArgument` error
(`IsArgument`) before any request.

## Errors

Failures are one type, `*verifactu.Error`, with `Kind`, `Status`, `Code` (`vf....`), `Title`, `Detail`, `Errors`
(`Field`, `Code`, `Message`), `RequestID`, `RetryAfter` and the raw `Body`. Use `errors.As` or the helpers
`IsAuthentication`, `IsPermission`, `IsNotFound`, `IsConflict`, `IsValidation`, `IsRateLimit`, `IsServer`,
`IsConnection`, `IsSignature`, `IsArgument`, and `Code(err)`. Connection, signature and argument errors have no
API code (`Code` is empty): use `Kind`.

```go
if _, err := client.GetRecord(ctx, "rec_x"); verifactu.IsNotFound(err) { ... }
```

## Retries and idempotency

429, 503, 409 `vf.idempotency.in_progress` and network errors where the request may not have arrived (refused,
reset, timeout; not certificate errors) are retried up to `max_retries` times, waiting `Retry-After` (capped at 60 s)
or exponential backoff with jitter (capped at 30 s). If the context deadline is earlier than the wait, the 429/503/409
error is returned at once. A `DeleteWebhook` retried after a network error that gets 404 succeeds (the first attempt
was processed). Other 4xx and 500 are never retried. Every POST sends an `Idempotency-Key`: yours
(`verifactu.WithIdempotencyKey("...")`) or a UUID v4 generated once per call and reused on each retry.

## Pagination

List methods return one page (`Data["data"]`, `Data["next"]`) and take `Params{"cursor": ..., "limit": ...}`.
The `Iter*` methods follow `next` for you:

```go
p := client.IterRecords(issuerID, verifactu.Params{"limit": 100})
for p.Next(ctx) {
	fmt.Println(p.Item()["id"])
}
if err := p.Err(); err != nil { ... }
```

## Webhooks

`verifactu.Verify(body, header, secret, opts...)` checks `Verifactu-Signature` over the raw body in constant time,
rejects timestamps further than 300 s from now (`WithTolerance`, `WithNow`), and returns the parsed event. An empty
secret always fails.

## Tests

```
go test ./...
```

The integration test runs when `VERIFACTU_API_KEY`, `VERIFACTU_BASE_URL` and `VERIFACTU_TEST_NIF` are set.

## Links

Docs: https://www.verifactu.com/api/ · Contract: https://github.com/verifactu/api ·
Questions: https://github.com/verifactu/api/discussions
