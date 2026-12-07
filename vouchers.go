// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"time"
)

func (s *Service) IssueVouchers(ctx context.Context, actor Actor, productID string, in VoucherInput) (VoucherBatch, error) {
	if actor.ID <= 0 || !idValid(productID) || !keyValid(in.RequestKey) || in.Quantity < 1 || in.Quantity > maxQuantity || in.Count < 1 || in.Count > maxBatch || in.ExpiresAt < 0 {
		return VoucherBatch{}, ErrInvalid
	}
	commandID, hash := s.hash("issue-vouchers", actor.ID, in.RequestKey), s.hash("issue-vouchers-input", productID, in)
	var result VoucherBatch
	err := s.mutate(ctx, func(st *state) (bool, error) {
		product, ok := st.Products[productID]
		if !ok {
			return false, ErrNotFound
		}
		if product.OwnerID != actor.ID {
			return false, ErrForbidden
		}
		if found, err := s.replay(st, commandID, hash, &result); found || err != nil {
			return false, err
		}
		if in.ExpiresAt != 0 && in.ExpiresAt <= time.Now().Unix() {
			return false, ErrInvalid
		}
		result = VoucherBatch{ProductID: productID, Quantity: in.Quantity, ExpiresAt: in.ExpiresAt, Vouchers: make([]VoucherCode, 0, in.Count)}
		for i := 0; i < in.Count; i++ {
			code, id, err := newVoucher()
			if err != nil {
				return false, err
			}
			if _, ok := st.Vouchers[id]; ok {
				return false, ErrConflict
			}
			st.Vouchers[id] = voucher{ID: id, ProductID: productID, Quantity: in.Quantity, ExpiresAt: in.ExpiresAt}
			result.Vouchers = append(result.Vouchers, VoucherCode{ID: id, Code: code})
		}
		// Exact retries recover the issued batch from age ciphertext. Git history
		// never contains a bearer voucher in plaintext.
		return true, s.remember(st, commandID, hash, result)
	})
	return result, err
}

func (s *Service) RevokeVoucher(ctx context.Context, actor Actor, productID, id, requestKey string) error {
	if actor.ID <= 0 || !idValid(productID) || !idValid(id) || !keyValid(requestKey) {
		return ErrInvalid
	}
	commandID, hash := s.hash("revoke-voucher", actor.ID, requestKey), s.hash("revoke-voucher-input", productID, id)
	return s.mutate(ctx, func(st *state) (bool, error) {
		product, ok := st.Products[productID]
		if !ok {
			return false, ErrNotFound
		}
		if product.OwnerID != actor.ID {
			return false, ErrForbidden
		}
		var result bool
		if found, err := s.replay(st, commandID, hash, &result); found || err != nil {
			return false, err
		}
		value, ok := st.Vouchers[id]
		if !ok || value.ProductID != productID {
			return false, ErrNotFound
		}
		if value.OrderID != "" {
			return false, ErrConflict
		}
		value.Revoked = true
		st.Vouchers[id] = value
		return true, s.remember(st, commandID, hash, true)
	})
}

func (s *Service) Redeem(ctx context.Context, actor Actor, in RedemptionInput) (Delivery, error) {
	id := voucherID(in.Code)
	if actor.ID <= 0 || id == "" || !keyValid(in.RequestKey) {
		return Delivery{}, ErrInvalid
	}
	if _, err := parseRecipient(actor.Recipient); err != nil {
		return Delivery{}, err
	}
	orderID, hash := s.hash("redeem", actor.ID, in.RequestKey), s.hash("redeem-input", actor.ID, id)
	var result storedOrder
	err := s.mutate(ctx, func(st *state) (bool, error) {
		if prior, ok := st.Orders[orderID]; ok {
			if prior.BuyerID != actor.ID {
				return false, ErrForbidden
			}
			if prior.RequestHash != hash {
				return false, ErrConflict
			}
			result = prior
			return false, nil
		}
		value, ok := st.Vouchers[id]
		if !ok {
			return false, ErrNotFound
		}
		if value.OrderID != "" {
			return false, ErrConflict
		}
		if value.Revoked {
			return false, ErrRevoked
		}
		if value.ExpiresAt != 0 && value.ExpiresAt <= time.Now().Unix() {
			return false, ErrExpired
		}
		product, ok := st.Products[value.ProductID]
		if !ok {
			return false, ErrUnavailable
		}
		if !product.Published {
			return false, ErrConflict
		}
		result = storedOrder{Order: Order{FrozenOrder: FrozenOrder{ID: orderID, ProductID: product.ID, ProductTitle: product.Title, SellerID: product.OwnerID, BuyerID: actor.ID, Quantity: value.Quantity, Total: Price{Unit: product.Price.Unit}, PaymentMethod: "voucher", CreatedAt: time.Now().Unix()}, Method: "voucher", Recipient: actor.Recipient}, VoucherID: id, Plan: product.Plan, RequestHash: hash}
		stockIDs, err := reserveStock(st, product, orderID, value.Quantity)
		if err != nil {
			return false, err
		}
		result.StockIDs = stockIDs
		if err := s.fulfill(ctx, st, &result); err != nil {
			return false, err
		}
		value.OrderID = orderID
		st.Vouchers[id] = value
		st.Orders[orderID] = result
		return true, nil
	})
	if err != nil {
		return Delivery{}, err
	}
	return s.delivery(result)
}
