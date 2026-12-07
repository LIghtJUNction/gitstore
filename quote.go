// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"
)

type quotePayload struct {
	ActorID             int64  `json:"actor"`
	ProductID           string `json:"product"`
	ProductHash         string `json:"revision"`
	Quantity            int    `json:"quantity"`
	PaymentMethod       string `json:"method"`
	Total               Price  `json:"total"`
	Fee                 int64  `json:"fee"`
	SellerNet           int64  `json:"seller_net"`
	Reference           string `json:"reference"`
	ExpiresAt           int64  `json:"expires_at"`
	ProviderAmountMinor int64  `json:"provider_amount_minor,omitempty"`
	ProviderCurrency    string `json:"provider_currency,omitempty"`
}

func (s *Service) PaymentMethods(ctx context.Context, actor Actor, sellerID int64) ([]PaymentMethod, error) {
	if actor.ID <= 0 || sellerID <= 0 {
		return nil, ErrInvalid
	}
	if s.payments == nil {
		return []PaymentMethod{}, nil
	}
	provider, ok := s.payments.(PaymentMethodProvider)
	if !ok {
		return nil, ErrPaymentUnavailable
	}
	methods, err := provider.Methods(ctx, actor, sellerID)
	if err != nil {
		return nil, err
	}
	if len(methods) > 16 {
		return nil, ErrUnavailable
	}
	seen := map[string]bool{}
	for _, method := range methods {
		if !keyValid(method.ID) || len(method.ID) > 64 || !textValid(method.Label, 100, false) || seen[method.ID] || (method.Kind != "balance" && method.Kind != "platform" && method.Kind != "seller") {
			return nil, ErrUnavailable
		}
		seen[method.ID] = true
	}
	if methods == nil {
		methods = []PaymentMethod{}
	}
	return methods, nil
}

func (s *Service) Quote(ctx context.Context, actor Actor, productID string, quantity int, method string) (Quote, error) {
	if actor.ID <= 0 || !idValid(productID) || quantity < 1 || quantity > maxQuantity {
		return Quote{}, ErrInvalid
	}
	if method == "" {
		method = "balance"
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return Quote{}, err
	}
	product, ok := st.Products[productID]
	if !ok || !product.Published {
		return Quote{}, ErrNotFound
	}
	if !slices.Contains(product.PaymentMethods, method) {
		return Quote{}, ErrInvalid
	}
	if product.Price.Amount > math.MaxInt64/int64(quantity) {
		return Quote{}, ErrInvalid
	}
	total := Price{Amount: product.Price.Amount * int64(quantity), Unit: product.Price.Unit}
	frozen := FrozenOrder{ProductID: product.ID, ProductTitle: product.Title, SellerID: product.OwnerID, BuyerID: actor.ID, Quantity: quantity, Total: total, PaymentMethod: method}
	now := time.Now().Unix()
	provider := PaymentQuote{ExpiresAt: now + 300}
	if total.Amount > 0 {
		quoter, ok := s.payments.(PaymentQuoter)
		if !ok || s.payments == nil {
			return Quote{}, ErrPaymentUnavailable
		}
		provider, err = quoter.Quote(ctx, actor, frozen)
		if err != nil {
			return Quote{}, err
		}
		if provider.ExpiresAt == 0 || provider.ExpiresAt > now+300 {
			provider.ExpiresAt = now + 300
		}
	}
	if provider.ExpiresAt <= now || provider.FeeAmount < 0 || provider.FeeAmount > total.Amount || provider.SellerAmount != total.Amount-provider.FeeAmount || len(provider.Reference) > 256 {
		return Quote{}, ErrUnavailable
	}
	if provider.ProviderAmountMinor < 0 || provider.ProviderAmountMinor == 0 && provider.ProviderCurrency != "" || provider.ProviderAmountMinor > 0 && (len(provider.ProviderCurrency) != 3 || !(Price{Amount: provider.ProviderAmountMinor, Unit: provider.ProviderCurrency}).valid()) {
		return Quote{}, ErrUnavailable
	}
	payload := quotePayload{ActorID: actor.ID, ProductID: productID, ProductHash: s.hash("product-revision", product), Quantity: quantity, PaymentMethod: method, Total: total, Fee: provider.FeeAmount, SellerNet: provider.SellerAmount, Reference: provider.Reference, ExpiresAt: provider.ExpiresAt, ProviderAmountMinor: provider.ProviderAmountMinor, ProviderCurrency: provider.ProviderCurrency}
	raw, _ := json.Marshal(payload)
	token := base64.RawURLEncoding.EncodeToString(raw) + "." + s.hash("quote", payload)
	return Quote{ProductID: productID, Quantity: quantity, PaymentMethod: method, Subtotal: total, Total: total, Fee: Price{Amount: payload.Fee, Unit: total.Unit}, SellerNet: Price{Amount: payload.SellerNet, Unit: total.Unit}, QuoteID: token, ExpiresAt: payload.ExpiresAt, ProviderAmountMinor: payload.ProviderAmountMinor, ProviderCurrency: payload.ProviderCurrency}, nil
}

func (s *Service) verifyQuote(actor Actor, product storedProduct, in OrderInput) (quotePayload, error) {
	if len(in.QuoteID) > 16384 {
		return quotePayload{}, ErrInvalid
	}
	encoded, signature, ok := strings.Cut(in.QuoteID, ".")
	if !ok {
		return quotePayload{}, ErrConflict
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return quotePayload{}, ErrConflict
	}
	var payload quotePayload
	if json.Unmarshal(raw, &payload) != nil || !hmac.Equal([]byte(signature), []byte(s.hash("quote", payload))) {
		return quotePayload{}, ErrConflict
	}
	if payload.ActorID != actor.ID || payload.ProductID != product.ID || payload.ProductHash != s.hash("product-revision", product) || payload.Quantity != in.Quantity || payload.PaymentMethod != in.PaymentMethod || payload.ExpiresAt <= time.Now().Unix() {
		return quotePayload{}, ErrConflict
	}
	return payload, nil
}
