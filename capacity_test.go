// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestOversizeDeliveryFailsBeforeFinancialAuthorization(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{}
	s, _ := newStore(t, payments)
	seller, _ := user(t, 120)
	buyer, _ := user(t, 121)
	text := strings.Repeat("<", maxItemBytes)
	p := product(t, s, seller, 1, Step{Type: "text", Text: text}, Step{Type: "text", Text: text}, Step{Type: "text", Text: text})
	quote, err := s.Quote(ctx, buyer, p.ID, maxQuantity, "balance")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: maxQuantity, QuoteID: quote.QuoteID, RequestKey: "oversize"})
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("oversize delivery: %v", err)
	}
	if payments.authorizeCalls != 0 {
		t.Fatal("an impossible delivery reached financial authorization")
	}
	orders, err := s.ListOrders(ctx, buyer, "", 100)
	if err != nil || len(orders.Items) != 0 {
		t.Fatal("capacity failure persisted an undeliverable order")
	}
}

func TestPendingDeliveryBudgetSurvivesOtherWritesAndRestart(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{loseAuthorize: true}
	s, cfg := newStore(t, payments)
	seller, _ := user(t, 130)
	buyer, _ := user(t, 131)
	secret := strings.Repeat("<", maxItemBytes)
	p := product(t, s, seller, 100, Step{Type: "text", Text: secret})
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, QuoteID: quote.QuoteID, RequestKey: "paid-near-capacity"})
	if !errors.Is(err, ErrPaymentPending) || len(pending.Parts) != 0 || pending.Ciphertext != "" {
		t.Fatalf("unknown authorization exposed delivery: %+v %v", pending, err)
	}
	// Bounded encrypted replay entries represent existing metadata. Fill the
	// remaining unreserved area in one fixture transaction, leaving less space
	// than the next public catalog write needs.
	plain, _ := json.Marshal(strings.Repeat("metadata-fixture", 4096))
	sealed, err := s.seal(plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixture := command{Hash: s.hash("capacity-fixture"), Result: sealed}
	if err := s.mutate(ctx, func(st *state) (bool, error) {
		raw, _ := json.Marshal(st)
		order := st.Orders[pending.ID]
		orderJSON, _ := json.Marshal(order)
		unspent := order.CapacityBytes - len(orderJSON)
		entry, _ := json.Marshal(fixture)
		entryBytes := len(entry) + 64 + 4
		count := (maxStateBytes - len(raw) - unspent - (16 << 10)) / entryBytes
		for i := 0; i < count; i++ {
			st.Commands[s.hash("capacity-fixture", i)] = fixture
		}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	steps := make([]Step, 4)
	for i := range steps {
		steps[i] = Step{Type: "text", Text: strings.Repeat("x", maxItemBytes)}
	}
	_, err = s.SaveProduct(ctx, seller, ProductInput{Title: "Extra listing", Price: Price{Unit: "credits"}, Steps: steps, Published: true, RequestKey: "extra-listing"})
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("catalog write consumed a pending delivery budget: %v", err)
	}
	restarted, err := Open(ctx, cfg, Options{Payments: payments})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Recover(ctx, 20); err != nil {
		t.Fatal(err)
	}
	delivered, err := restarted.Delivery(ctx, buyer, pending.ID)
	if err != nil || delivered.State != Fulfilled || len(delivered.Parts) != 1 || delivered.Parts[0].Text != secret {
		t.Fatalf("reserved delivery could not finish: %s %v", delivered.State, err)
	}
	if payments.authorizeCalls != 1 || len(payments.authorized) != 1 || len(payments.completed) != 1 {
		t.Fatal("capacity recovery changed the original financial operation")
	}
}

func TestEscapedStockFitsItsAdvertisedTextLimit(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, nil)
	seller, _ := user(t, 140)
	buyer, _ := user(t, 141)
	p := product(t, s, seller, 0, Step{Type: "unique_stock"})
	text := strings.Repeat("<", maxItemBytes)
	if _, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "escaped-stock", Items: []string{text}}); err != nil {
		t.Fatal(err)
	}
	batch := issue(t, s, seller, p.ID, "escaped-voucher", 1)
	delivery, err := s.Redeem(ctx, buyer, RedemptionInput{Code: batch.Vouchers[0].Code, RequestKey: "escaped-redeem"})
	if err != nil || len(delivery.Parts) != 1 || delivery.Parts[0].Text != text {
		t.Fatalf("accepted stock could not be delivered after JSON escaping: %v", err)
	}
}
