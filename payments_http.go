// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTPPayments connects the standalone CLI to a trusted financial host. The
// service token authenticates this backend; current user credentials are sent
// separately for methods, quotes and escrow authorization. It stores no tokens.
type HTTPPayments struct {
	base   string
	token  string
	client *http.Client
}

func TrustedHTTPURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(parsed.Hostname())
	return parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

func NewHTTPPayments(base, token string) (*HTTPPayments, error) {
	if !TrustedHTTPURL(base) || len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, "\r\n") {
		return nil, ErrInvalid
	}
	return &HTTPPayments{base: strings.TrimRight(base, "/"), token: token, client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (p *HTTPPayments) call(ctx context.Context, path string, actor Actor, input, output any) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return ErrInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+"/"+path, bytes.NewReader(raw))
	if err != nil {
		return ErrInvalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+p.token)
	if actor.Credential != "" {
		request.Header.Set("X-LMM-User-Credential", actor.Credential)
	}
	response, err := p.client.Do(request)
	if err != nil {
		return ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		return ErrUnavailable
	}
	var envelope struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64<<10))
	if decoder.Decode(&envelope) != nil || !envelope.Success || json.Unmarshal(envelope.Data, output) != nil {
		return ErrUnavailable
	}
	return nil
}
func (p *HTTPPayments) Methods(ctx context.Context, actor Actor, sellerID int64) ([]PaymentMethod, error) {
	var result []PaymentMethod
	err := p.call(ctx, "methods", actor, struct {
		ActorID  int64 `json:"actor_id"`
		SellerID int64 `json:"seller_id"`
	}{actor.ID, sellerID}, &result)
	return result, err
}
func (p *HTTPPayments) Quote(ctx context.Context, actor Actor, order FrozenOrder) (PaymentQuote, error) {
	var result PaymentQuote
	err := p.call(ctx, "quote", actor, order, &result)
	return result, err
}
func (p *HTTPPayments) Authorize(ctx context.Context, actor Actor, order FrozenOrder) (PaymentReceipt, error) {
	var result PaymentReceipt
	err := p.call(ctx, "authorize", actor, order, &result)
	return result, err
}
func (p *HTTPPayments) Query(ctx context.Context, order FrozenOrder) (PaymentReceipt, error) {
	var result PaymentReceipt
	err := p.call(ctx, "query", Actor{}, order, &result)
	return result, err
}
func (p *HTTPPayments) Complete(ctx context.Context, order FrozenOrder, authorization PaymentReceipt, reference string) (PaymentReceipt, error) {
	input := struct {
		Order             FrozenOrder    `json:"order"`
		Authorization     PaymentReceipt `json:"authorization"`
		DeliveryReference string         `json:"delivery_reference"`
	}{order, authorization, reference}
	var result PaymentReceipt
	err := p.call(ctx, "complete", Actor{}, input, &result)
	return result, err
}
