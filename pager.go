package verifactu

import "context"

// Pager walks every item of a list endpoint, following "next" until it is null.
//
//	p := client.IterRecords(issuerID, verifactu.Params{"limit": 100})
//	for p.Next(ctx) {
//		item := p.Item()
//		...
//	}
//	if err := p.Err(); err != nil { ... }
type Pager struct {
	fetch  func(ctx context.Context, cursor string) (*Response, error)
	cursor string
	buf    []any
	item   map[string]any
	last   *Response
	done   bool
	err    error
}

// Next advances to the next item, fetching a page when needed. It returns
// false at the end or on error (see Err).
func (p *Pager) Next(ctx context.Context) bool {
	for len(p.buf) == 0 {
		if p.done || p.err != nil {
			return false
		}
		resp, err := p.fetch(ctx, p.cursor)
		if err != nil {
			p.err = err
			return false
		}
		p.last = resp
		p.buf, _ = resp.Data["data"].([]any)
		if next, ok := resp.Data["next"].(string); ok && next != "" {
			p.cursor = next
		} else {
			p.done = true
		}
	}
	p.item, _ = p.buf[0].(map[string]any)
	p.buf = p.buf[1:]
	return true
}

// Item is the current item.
func (p *Pager) Item() map[string]any { return p.item }

// Err is the error that stopped the iteration, if any.
func (p *Pager) Err() error { return p.err }

// Page is the last page fetched ({data, next}), or nil.
func (p *Pager) Page() *Response { return p.last }

func withCursor(params Params, cursor string) Params {
	out := Params{}
	for k, v := range params {
		out[k] = v
	}
	if cursor != "" {
		out["cursor"] = cursor
	}
	return out
}

// IterIssuers iterates all issuers matching params.
func (c *Client) IterIssuers(params Params) *Pager {
	return &Pager{fetch: func(ctx context.Context, cur string) (*Response, error) {
		return c.ListIssuers(ctx, withCursor(params, cur))
	}}
}

// IterRecords iterates all records of an issuer matching params.
func (c *Client) IterRecords(issuerID string, params Params) *Pager {
	return &Pager{fetch: func(ctx context.Context, cur string) (*Response, error) {
		return c.ListRecords(ctx, issuerID, withCursor(params, cur))
	}}
}

// IterWebhooks iterates all webhooks.
func (c *Client) IterWebhooks(params Params) *Pager {
	return &Pager{fetch: func(ctx context.Context, cur string) (*Response, error) {
		return c.ListWebhooks(ctx, withCursor(params, cur))
	}}
}

// IterDeliveries iterates all deliveries of a webhook.
func (c *Client) IterDeliveries(webhookID string, params Params) *Pager {
	return &Pager{fetch: func(ctx context.Context, cur string) (*Response, error) {
		return c.ListDeliveries(ctx, webhookID, withCursor(params, cur))
	}}
}
