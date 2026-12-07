// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"slices"
	"sort"
	"time"
)

func (s *Service) CreateOrder(ctx context.Context, actor Actor, in OrderInput) (Delivery, error) {
	if actor.ID <= 0 || !idValid(in.ProductID) || !keyValid(in.RequestKey) || in.Quantity < 1 || in.Quantity > maxQuantity || len(in.QuoteID) > 16384 {
		return Delivery{}, ErrInvalid
	}
	if _, err := parseRecipient(actor.Recipient); err != nil {
		return Delivery{}, err
	}
	if in.PaymentMethod == "" {
		in.PaymentMethod = "balance"
	}
	id, hash := s.hash("order", actor.ID, in.RequestKey), s.hash("order-input", in)
	var result storedOrder
	err := s.mutate(ctx, func(st *state) (bool, error) {
		if previous, ok := st.Orders[id]; ok {
			if previous.BuyerID != actor.ID {
				return false, ErrForbidden
			}
			if previous.RequestHash != hash {
				return false, ErrConflict
			}
			result = previous
			return false, nil
		}
		product, ok := st.Products[in.ProductID]
		if !ok || !product.Published {
			return false, ErrNotFound
		}
		if !slices.Contains(product.PaymentMethods, in.PaymentMethod) || product.Price.Amount > math.MaxInt64/int64(in.Quantity) {
			return false, ErrInvalid
		}
		total := Price{Amount: product.Price.Amount * int64(in.Quantity), Unit: product.Price.Unit}
		quote := quotePayload{}
		if total.Amount > 0 {
			if s.payments == nil {
				return false, ErrPaymentUnavailable
			}
			if _, ok := s.payments.(PaymentQuoter); !ok {
				return false, ErrPaymentUnavailable
			}
			var err error
			quote, err = s.verifyQuote(actor, product, in)
			if err != nil {
				return false, err
			}
			if quote.Total != total {
				return false, ErrConflict
			}
		}
		result = storedOrder{Order: Order{FrozenOrder: FrozenOrder{ID: id, ProductID: product.ID, ProductTitle: product.Title, SellerID: product.OwnerID, BuyerID: actor.ID, Quantity: in.Quantity, Total: total, PaymentMethod: in.PaymentMethod, FeeAmount: quote.Fee, SellerAmount: quote.SellerNet, QuoteReference: quote.Reference, CreatedAt: time.Now().Unix()}, State: PendingPayment, Method: "provider", Recipient: actor.Recipient}, Plan: product.Plan, RequestHash: hash}
		ids, err := reserveStock(st, product, id, in.Quantity)
		if err != nil {
			return false, err
		}
		result.StockIDs = ids
		if total.Amount == 0 {
			result.Method = "free"
			if err := s.fulfill(ctx, st, &result); err != nil {
				return false, err
			}
		} else {
			result.CapacityBytes, err = s.deliveryCapacity(st, result)
			if err != nil {
				return false, err
			}
		}
		st.Orders[id] = result
		return true, nil
	})
	if err != nil {
		return Delivery{}, err
	}
	return s.resume(ctx, actor, result)
}

func (s *Service) ResumeOrder(ctx context.Context, actor Actor, id string) (Delivery, error) {
	if actor.ID <= 0 || !idValid(id) {
		return Delivery{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return Delivery{}, err
	}
	order, ok := st.Orders[id]
	if !ok {
		return Delivery{}, ErrNotFound
	}
	if order.BuyerID != actor.ID {
		return Delivery{}, ErrForbidden
	}
	return s.resume(ctx, actor, order)
}

func (s *Service) CancelOrder(ctx context.Context, actor Actor, id string) (Delivery, error) {
	if actor.ID <= 0 || !idValid(id) {
		return Delivery{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return Delivery{}, err
	}
	order, ok := st.Orders[id]
	if !ok {
		return Delivery{}, ErrNotFound
	}
	if order.BuyerID != actor.ID {
		return Delivery{}, ErrForbidden
	}
	if order.State == Rejected {
		return s.delivery(order)
	}
	if order.State != PendingPayment || order.Payment.Outcome == "succeeded" {
		return Delivery{}, ErrConflict
	}
	canceler, ok := s.payments.(PaymentCanceler)
	if !ok {
		return Delivery{}, ErrPaymentUnavailable
	}
	receipt, err := canceler.Cancel(ctx, actor, order.FrozenOrder)
	if err != nil || receipt.Outcome == "pending" {
		result, _ := s.delivery(order)
		return result, ErrPaymentPending
	}
	if receipt.Outcome != "rejected" {
		return Delivery{}, ErrConflict
	}
	result, err := s.ConfirmPayment(ctx, id, receipt)
	if errors.Is(err, ErrPaymentRejected) {
		return result, nil
	}
	return result, err
}

func (s *Service) resume(ctx context.Context, actor Actor, order storedOrder) (Delivery, error) {
	switch order.State {
	case Fulfilled:
		return s.delivery(order)
	case Rejected:
		result, err := s.delivery(order)
		if err != nil {
			return Delivery{}, err
		}
		return result, ErrPaymentRejected
	case PendingSettlement:
		return s.complete(ctx, order.ID)
	case PendingPayment:
		if order.Payment.Outcome == "succeeded" {
			return s.finishAuthorized(ctx, order.ID)
		}
		if s.payments == nil {
			return Delivery{Order: order.Order, Parts: []DeliveryPart{}}, ErrPaymentUnavailable
		}
		receipt, err := s.payments.Authorize(ctx, actor, order.FrozenOrder)
		if err != nil {
			return Delivery{Order: order.Order, Parts: []DeliveryPart{}}, ErrPaymentPending
		}
		return s.ConfirmPayment(ctx, order.ID, receipt)
	default:
		return Delivery{}, ErrUnavailable
	}
}

func validReceipt(order storedOrder, receipt PaymentReceipt) bool {
	if receipt.OrderID != order.ID || receipt.Amount != order.Total.Amount || receipt.Unit != order.Total.Unit {
		return false
	}
	switch receipt.Outcome {
	case "pending":
		return len(receipt.Reference) <= 512 && len(receipt.CommandHash) <= 512
	case "rejected":
		return receipt.CheckoutURL == ""
	case "succeeded":
		return keyValid(receipt.Reference) && keyValid(receipt.CommandHash) && receipt.FeeAmount == order.FeeAmount && receipt.SellerAmount == order.SellerAmount && receipt.FeeAmount >= 0 && receipt.FeeAmount <= receipt.Amount && receipt.SellerAmount == receipt.Amount-receipt.FeeAmount
	}
	return false
}

// ConfirmPayment is a trusted host/webhook port. It is intentionally absent
// from the public HTTP handler. The host verifies provider signatures, amount,
// account and immutable command binding before supplying this receipt.
func (s *Service) ConfirmPayment(ctx context.Context, id string, receipt PaymentReceipt) (Delivery, error) {
	if !idValid(id) {
		return Delivery{}, ErrInvalid
	}
	var result storedOrder
	err := s.mutate(ctx, func(st *state) (bool, error) {
		order, ok := st.Orders[id]
		if !ok {
			return false, ErrNotFound
		}
		if order.Method != "provider" {
			return false, ErrConflict
		}
		if order.State != PendingPayment {
			result = order
			return false, nil
		}
		if order.Payment.Outcome == "succeeded" {
			result = order
			return false, nil
		}
		if !validReceipt(order, receipt) {
			return false, ErrConflict
		}
		savedReceipt := receipt
		savedReceipt.CheckoutURL = ""
		if receipt.Outcome == "pending" && order.Payment == savedReceipt {
			previous, err := s.delivery(order)
			if err != nil {
				return false, err
			}
			if receipt.CheckoutURL == "" || receipt.CheckoutURL == previous.CheckoutURL {
				result = order
				return false, nil
			}
		}
		if receipt.Outcome == "pending" && receipt.CheckoutURL != "" {
			parsed, err := url.Parse(receipt.CheckoutURL)
			if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || len(receipt.CheckoutURL) > 8192 {
				return false, ErrInvalid
			}
			plain, _ := json.Marshal(struct {
				OrderID string `json:"order_id"`
				URL     string `json:"url"`
			}{id, receipt.CheckoutURL})
			order.Checkout, err = s.seal(plain, nil)
			if err != nil {
				return false, err
			}
		}
		order.Payment = savedReceipt
		switch receipt.Outcome {
		case "rejected":
			for _, stockID := range order.StockIDs {
				item, ok := st.Stock[stockID]
				if !ok || item.OrderID != id {
					return false, ErrConflict
				}
				item.OrderID = ""
				st.Stock[stockID] = item
			}
			order.State = Rejected
			order.CapacityBytes = 0
			order.Checkout = ""
		}
		st.Orders[id] = order
		result = order
		return true, nil
	})
	if err != nil {
		return Delivery{}, err
	}
	if result.State == PendingSettlement {
		return s.complete(ctx, id)
	}
	if result.Payment.Outcome == "succeeded" && result.State == PendingPayment {
		return s.finishAuthorized(ctx, id)
	}
	delivery, err := s.delivery(result)
	if err != nil {
		return Delivery{}, err
	}
	if result.State == PendingPayment {
		return delivery, ErrPaymentPending
	}
	if result.State == Rejected {
		return delivery, ErrPaymentRejected
	}
	return delivery, nil
}

func (s *Service) finishAuthorized(ctx context.Context, id string) (Delivery, error) {
	var order storedOrder
	err := s.mutate(ctx, func(st *state) (bool, error) {
		current, ok := st.Orders[id]
		if !ok {
			return false, ErrNotFound
		}
		order = current
		if current.State == Fulfilled || current.State == PendingSettlement {
			return false, nil
		}
		if current.State != PendingPayment || current.Payment.Outcome != "succeeded" || !validReceipt(current, current.Payment) {
			return false, ErrConflict
		}
		if err := s.fulfill(ctx, st, &current); err != nil {
			return false, err
		}
		st.Orders[id] = current
		order = current
		return true, nil
	})
	if err != nil {
		return Delivery{Order: order.Order, Parts: []DeliveryPart{}}, ErrPaymentPending
	}
	if order.State == Fulfilled {
		return s.delivery(order)
	}
	return s.complete(ctx, id)
}

func (s *Service) complete(ctx context.Context, id string) (Delivery, error) {
	st, _, err := s.read(ctx)
	if err != nil {
		return Delivery{}, err
	}
	order, ok := st.Orders[id]
	if !ok {
		return Delivery{}, ErrNotFound
	}
	if order.State == Fulfilled {
		return s.delivery(order)
	}
	if order.State != PendingSettlement {
		return Delivery{}, ErrConflict
	}
	result, err := s.delivery(order)
	if err != nil {
		return Delivery{}, err
	}
	if order.Settlement.Outcome == "rejected" {
		return result, ErrPaymentRejected
	}
	if s.payments == nil {
		return result, ErrPaymentUnavailable
	}
	receipt, err := s.payments.Complete(ctx, order.FrozenOrder, order.Payment, order.DeliveryRef)
	if err != nil {
		return result, ErrPaymentPending
	}
	if !validReceipt(order, receipt) || receipt.CheckoutURL != "" {
		return result, ErrConflict
	}
	err = s.mutate(ctx, func(st *state) (bool, error) {
		current, ok := st.Orders[id]
		if !ok {
			return false, ErrUnavailable
		}
		if current.State == Fulfilled {
			order = current
			return false, nil
		}
		if current.State != PendingSettlement || current.DeliveryRef != order.DeliveryRef || current.Payment != order.Payment {
			return false, ErrConflict
		}
		current.Settlement = receipt
		if receipt.Outcome == "succeeded" {
			current.State = Fulfilled
			current.CapacityBytes = 0
		}
		st.Orders[id] = current
		order = current
		return true, nil
	})
	if err != nil {
		return result, ErrPaymentPending
	}
	result, err = s.delivery(order)
	if err != nil {
		return Delivery{}, err
	}
	if order.State != Fulfilled {
		if receipt.Outcome == "rejected" {
			return result, ErrPaymentRejected
		}
		return result, ErrPaymentPending
	}
	return result, nil
}

// Recover queries original pending authorizations when the host supports Query,
// finishes authorized deliveries and completes their existing escrow grants.
// Unknown results remain pending. This worker retains no user credentials.
func (s *Service) Recover(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		return ErrInvalid
	}
	if !s.recoveryMu.TryLock() {
		return nil
	}
	defer s.recoveryMu.Unlock()
	st, _, err := s.read(ctx)
	if err != nil {
		return err
	}
	ids := []string{}
	for id, order := range st.Orders {
		if id > s.recoveryAfter && (order.State == PendingSettlement || order.State == PendingPayment) && order.Settlement.Outcome != "rejected" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	var result error
	for _, id := range ids {
		if ctx.Err() != nil {
			return errors.Join(result, ctx.Err())
		}
		s.recoveryAfter = id
		var err error
		order := st.Orders[id]
		if order.State == PendingPayment && order.Payment.Outcome != "succeeded" {
			if query, ok := s.payments.(PaymentQuerier); ok {
				receipt, queryErr := query.Query(ctx, order.FrozenOrder)
				if queryErr == nil {
					_, err = s.ConfirmPayment(ctx, id, receipt)
				}
			}
		} else {
			_, err = s.finishAuthorized(ctx, id)
		}
		if err != nil && !errors.Is(err, ErrPaymentPending) {
			result = errors.Join(result, err)
		}
	}
	if len(ids) < limit {
		s.recoveryAfter = ""
	}
	return result
}
