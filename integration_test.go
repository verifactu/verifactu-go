package verifactu

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// Runs against a real API (see README). Skipped without VERIFACTU_API_KEY,
// VERIFACTU_BASE_URL and VERIFACTU_TEST_NIF.
func TestIntegration(t *testing.T) {
	key, base, nif := os.Getenv("VERIFACTU_API_KEY"), os.Getenv("VERIFACTU_BASE_URL"), os.Getenv("VERIFACTU_TEST_NIF")
	if key == "" || base == "" || nif == "" {
		t.Skip("VERIFACTU_API_KEY, VERIFACTU_BASE_URL and VERIFACTU_TEST_NIF not set")
	}
	ctx := context.Background()
	c := NewClient(key, WithBaseURL(base))
	suffix := fmt.Sprint(time.Now().UnixNano())

	must := func(resp *Response, err error) *Response {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1-2. create issuer, replay with the same key
	issuerBody := map[string]any{
		"nif": nif, "legal_name": "Tienda Ejemplo SL", "reference": "customer-" + suffix,
		"user_ref": "user-77", "issuance_model": "own",
	}
	idem := "issuer-" + suffix
	first := must(c.CreateIssuer(ctx, issuerBody, WithIdempotencyKey(idem)))
	issuerID, _ := first.Data["id"].(string)
	if issuerID == "" || first.Replayed {
		t.Fatalf("create issuer: %+v", first)
	}
	again := must(c.CreateIssuer(ctx, issuerBody, WithIdempotencyKey(idem)))
	if again.Data["id"] != issuerID || !again.Replayed {
		t.Fatalf("replay: %+v", again)
	}

	// 3. list, get, update
	list := must(c.ListIssuers(ctx, Params{"nif": nif}))
	if _, ok := list.Data["data"].([]any); !ok {
		t.Fatalf("list issuers: %+v", list.Data)
	}
	if got := must(c.GetIssuer(ctx, issuerID)); got.Data["id"] != issuerID {
		t.Fatalf("get issuer: %+v", got.Data)
	}
	must(c.UpdateIssuer(ctx, issuerID, map[string]any{"representation": map[string]any{
		"status": "registered", "type": "direct", "document_ref": "REP-2026-118", "date": "2026-11-02",
	}}))

	// 4. webhook
	wh := must(c.CreateWebhook(ctx, map[string]any{
		"url": "https://example.com/hooks/verifactu", "events": []string{"record.accepted", "record.rejected"},
	}))
	whID, _ := wh.Data["id"].(string)
	if s, _ := wh.Data["secret"].(string); whID == "" || s == "" {
		t.Fatalf("webhook: %+v", wh.Data)
	}

	// 5. records
	rec := must(c.CreateRecords(ctx, issuerID, map[string]any{"records": []any{map[string]any{
		"operation": "registration", "reference": "order-" + suffix, "invoice_number": "A-2026-" + suffix[len(suffix)-6:],
		"issue_date": time.Now().Format("2006-01-02"), "invoice_type": "F1", "description": "Venta de material de oficina",
		"recipients":       []any{map[string]any{"name": "Cliente Ejemplo SL", "nif": "89890002E"}},
		"lines":            []any{map[string]any{"regime_key": "01", "qualification": "S1", "tax_rate": "21", "base": "100.00"}},
		"total_tax_amount": "21.00", "total_amount": "121.00",
	}}}))
	recs, _ := rec.Data["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("records: %+v", rec.Data)
	}
	r0 := recs[0].(map[string]any)
	recID, _ := r0["id"].(string)
	qr, _ := r0["qr"].(map[string]any)
	if r0["hash"] == nil || qr == nil || qr["url"] == nil || recID == "" {
		t.Fatalf("record missing hash/qr: %+v", r0)
	}

	// 6. poll until final
	deadline := time.Now().Add(60 * time.Second)
	for {
		got := must(c.GetRecord(ctx, recID))
		st, _ := got.Data["status"].(string)
		if st != "pending" && st != "sent" {
			t.Logf("record final status: %s", st)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("record still %s after 60 s", st)
		}
		time.Sleep(time.Second)
	}

	// 7. pages
	page := must(c.ListRecords(ctx, issuerID, Params{"limit": 1}))
	if d, _ := page.Data["data"].([]any); len(d) != 1 {
		t.Fatalf("limit=1 page: %+v", page.Data)
	}
	n := 0
	p := c.IterRecords(issuerID, Params{"limit": 1})
	for p.Next(ctx) {
		n++
	}
	if p.Err() != nil || n < 1 {
		t.Fatalf("iterate: n=%d err=%v", n, p.Err())
	}

	// 8. usage, webhooks, deliveries, delete
	today := time.Now().UTC().Format("2006-01-02")
	must(c.GetUsage(ctx, Params{"from": today, "to": today, "issuer_id": issuerID}))
	must(c.ListWebhooks(ctx, nil))
	must(c.ListDeliveries(ctx, whID, nil))
	if del := must(c.DeleteWebhook(ctx, whID)); del.Status != 204 {
		t.Fatalf("delete: %d", del.Status)
	}

	// 9. errors
	_, err := NewClient("vf_test_wrong", WithBaseURL(base)).ListIssuers(ctx, nil)
	if !IsAuthentication(err) || Code(err) != "vf.authentication.invalid_key" {
		t.Fatalf("bad key: %v", err)
	}
	_, err = c.CreateIssuer(ctx, map[string]any{"nif": nif, "legal_name": "X", "unknown_field": 1})
	var e *Error
	if !IsValidation(err) || !errors.As(err, &e) || len(e.Errors) == 0 {
		t.Fatalf("validation: %v", err)
	}
	if _, err = c.GetRecord(ctx, "rec_doesnotexist"); !IsNotFound(err) {
		t.Fatalf("not found: %v", err)
	}
}

// Runs the README quick start bodies against the real API.
func TestReadmeQuickStart(t *testing.T) {
	key, base := os.Getenv("VERIFACTU_API_KEY"), os.Getenv("VERIFACTU_BASE_URL")
	if key == "" || base == "" || os.Getenv("VERIFACTU_TEST_NIF") == "" {
		t.Skip("VERIFACTU_API_KEY, VERIFACTU_BASE_URL and VERIFACTU_TEST_NIF not set")
	}
	ctx := context.Background()
	client := NewClient(key, WithBaseURL(base))

	issuer, err := client.CreateIssuer(ctx, map[string]any{
		"nif": "89890001K", "legal_name": "Tienda Ejemplo SL",
		"reference": "customer-1042", "issuance_model": "own",
	})
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}
	rec := res.Data["records"].([]any)[0].(map[string]any)
	if rec["hash"] == nil || rec["qr"].(map[string]any)["url"] == nil {
		t.Fatalf("no hash/qr: %+v", rec)
	}
	t.Log(rec["hash"], rec["qr"].(map[string]any)["url"])
}
