// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func TestWorkerQueriesUnknownAuthorizationWithoutAnotherCharge(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{loseAuthorize: true}
	s, cfg := newStore(t, payments)
	seller, _ := user(t, 70)
	buyer, _ := user(t, 71)
	p := product(t, s, seller, 100, Step{Type: "text", Text: "paid private instructions"})
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, QuoteID: quote.QuoteID, RequestKey: "lost-pay"})
	if !errors.Is(err, ErrPaymentPending) || pending.State != PendingPayment {
		t.Fatalf("initial unknown: %+v %v", pending, err)
	}
	restarted, err := Open(ctx, cfg, Options{Payments: payments})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Recover(ctx, 20); err != nil {
		t.Fatal(err)
	}
	result, err := restarted.Delivery(ctx, buyer, pending.ID)
	if err != nil || result.State != Fulfilled || len(result.Parts) != 1 {
		t.Fatalf("worker did not recover original grant: %+v %v", result, err)
	}
	payments.mu.Lock()
	defer payments.mu.Unlock()
	if payments.authorizeCalls != 1 || payments.queryCalls != 1 || len(payments.authorized) != 1 || len(payments.completed) != 1 {
		t.Fatal("query recovery issued a new financial authorization")
	}
}

func TestExternalCheckoutProofIsBoundAndSecretLinkIsEncrypted(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{external: true}
	s, _ := newStore(t, payments)
	seller, _ := user(t, 80)
	buyer, _ := user(t, 81)
	p, err := s.SaveProduct(ctx, seller, ProductInput{Title: "Merchant item", Price: Price{Amount: 100, Unit: "credits"}, PaymentMethods: []string{"merchant"}, Published: true, Steps: []Step{{Type: "unique_stock"}}, RequestKey: "product"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "stock", Items: []string{"external-paid-card"}}); err != nil {
		t.Fatal(err)
	}
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "merchant")
	if err != nil {
		t.Fatal(err)
	}
	if quote.ProviderAmountMinor != 123 || quote.ProviderCurrency != "CNY" {
		t.Fatal("external provider charge was not included in the confirmation quote")
	}
	encoded, signature, _ := strings.Cut(quote.QuoteID, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(encoded)
	var changed quotePayload
	if err := json.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	changed.ProviderAmountMinor = 1
	raw, _ = json.Marshal(changed)
	forged := base64.RawURLEncoding.EncodeToString(raw) + "." + signature
	if _, err := s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, PaymentMethod: "merchant", QuoteID: forged, RequestKey: "changed-provider-quote"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed provider charge accepted: %v", err)
	}
	if payments.authorizeCalls != 0 {
		t.Fatal("changed confirmation reached the payment host")
	}
	pending, err := s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, PaymentMethod: "merchant", QuoteID: quote.QuoteID, RequestKey: "external-order"})
	if !errors.Is(err, ErrPaymentPending) || pending.CheckoutURL == "" || len(pending.Parts) != 0 {
		t.Fatalf("external checkout: %+v %v", pending, err)
	}
	assertGitHistoryLacks(t, s, "https://checkout.example/session/private-checkout-token", "external-paid-card")
	bad := paymentReceipt(pending.FrozenOrder, "pay", "succeeded")
	bad.Amount++
	if _, err := s.ConfirmPayment(ctx, pending.ID, bad); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed amount proof accepted: %v", err)
	}
	original, err := s.Delivery(ctx, buyer, pending.ID)
	if err != nil || original.State != PendingPayment || len(original.Parts) != 0 {
		t.Fatal("invalid proof released secret inventory")
	}
	confirmed := paymentReceipt(pending.FrozenOrder, "pay", "succeeded")
	delivered, err := s.ConfirmPayment(ctx, pending.ID, confirmed)
	if err != nil || delivered.State != Fulfilled || delivered.Parts[0].Text != "external-paid-card" {
		t.Fatalf("verified external proof: %+v %v", delivered, err)
	}
	replay, err := s.ConfirmPayment(ctx, pending.ID, confirmed)
	if err != nil || replay.Ciphertext != delivered.Ciphertext {
		t.Fatalf("repeated external callback changed shipment: %v", err)
	}
	if len(payments.completed) != 1 {
		t.Fatal("external callback captured twice")
	}
}

func TestPaidFileDeliverySurvivesLostSettlementAndUsesBuyerEnvelope(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{loseComplete: true}
	s, cfg := newStore(t, payments)
	seller, _ := user(t, 110)
	buyer, buyerKey := user(t, 111)
	binary := []byte{'P', 'K', 0, 255, 1, 128, 2}
	file, err := s.UploadFile(ctx, seller, UploadInput{Filename: "bundle.zip", ContentType: "application/zip", Data: binary, RequestKey: "file"})
	if err != nil {
		t.Fatal(err)
	}
	p := product(t, s, seller, 100, Step{Type: "text", Text: "paid instructions"}, Step{Type: "file", FileID: file.ID}, Step{Type: "unique_stock"})
	if _, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "stock", Items: []string{"paid-activation"}}); err != nil {
		t.Fatal(err)
	}
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, QuoteID: quote.QuoteID, RequestKey: "paid-file"})
	if !errors.Is(err, ErrPaymentPending) || delivery.State != PendingSettlement || len(delivery.Parts) != 3 || delivery.Parts[1].File == nil {
		t.Fatalf("lost settlement ACK hid committed delivery: %+v %v", delivery, err)
	}
	download, err := s.Download(ctx, buyer, delivery.ID, delivery.Parts[1].File.ID)
	if err != nil || !bytes.Equal(download.Data, binary) {
		t.Fatalf("pending-settlement file: %v", err)
	}
	st, _, err := s.read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sealedFile := st.Files[download.ID]
	ciphertext, err := s.git(ctx, nil, "cat-file", "blob", sealedFile.Blob)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := age.Decrypt(armor.NewReader(bytes.NewReader(ciphertext)), buyerKey)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(opened)
	var envelope filePayload
	if err != nil || json.Unmarshal(plain, &envelope) != nil || !bytes.Equal(envelope.Data, binary) || envelope.OwnerID != buyer.ID || envelope.OrderID != delivery.ID || envelope.File != download.File {
		t.Fatal("buyer file envelope did not bind binary data and order metadata")
	}
	restarted, err := Open(ctx, cfg, Options{Payments: payments})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Recover(ctx, 20); err != nil {
		t.Fatal(err)
	}
	completed, err := restarted.Delivery(ctx, buyer, delivery.ID)
	if err != nil || completed.State != Fulfilled || completed.Ciphertext != delivery.Ciphertext || len(payments.authorized) != 1 || len(payments.completed) != 1 {
		t.Fatalf("file recovery changed delivery or financial effects: %+v %v", completed, err)
	}
}

func TestKnownPaymentRejectionReleasesStockAndRemainsTerminal(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{reject: true}
	s, _ := newStore(t, payments)
	seller, _ := user(t, 90)
	buyer, _ := user(t, 91)
	p := product(t, s, seller, 100, Step{Type: "unique_stock"})
	_, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "stock", Items: []string{"unpaid-card"}})
	if err != nil {
		t.Fatal(err)
	}
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	in := OrderInput{ProductID: p.ID, Quantity: 1, QuoteID: quote.QuoteID, RequestKey: "denied"}
	result, err := s.CreateOrder(ctx, buyer, in)
	if !errors.Is(err, ErrPaymentRejected) || result.State != Rejected || len(result.Parts) != 0 {
		t.Fatalf("rejection: %+v %v", result, err)
	}
	view, err := s.Product(ctx, buyer, p.ID)
	if err != nil || view.Available != 1 {
		t.Fatal("rejection retained stock")
	}
	if _, err := s.CreateOrder(ctx, buyer, in); !errors.Is(err, ErrPaymentRejected) {
		t.Fatalf("rejected key was retried: %v", err)
	}
	if payments.authorizeCalls != 1 || payments.completeCalls != 0 {
		t.Fatal("terminal rejection created another payment")
	}
}

type cancellablePayments struct {
	*testPayments
	unknown bool
}

func (p *cancellablePayments) Cancel(_ context.Context, actor Actor, order FrozenOrder) (PaymentReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if actor.ID != order.BuyerID || actor.Credential == "" || p.requests[order.ID] != order {
		return PaymentReceipt{}, ErrForbidden
	}
	if p.unknown {
		return PaymentReceipt{}, ErrPaymentPending
	}
	receipt := paymentReceipt(order, "canceled", "rejected")
	p.authorized[order.ID] = receipt
	return receipt, nil
}

func TestCancellationRequiresDurableHostRejection(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{external: true}
	s, cfg := newStore(t, payments)
	seller, _ := user(t, 100)
	buyer, _ := user(t, 101)
	other, _ := user(t, 102)
	p := product(t, s, seller, 100, Step{Type: "unique_stock"})
	if _, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "stock", Items: []string{"reserved-unit"}}); err != nil {
		t.Fatal(err)
	}
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, QuoteID: quote.QuoteID, RequestKey: "pending-checkout"})
	if !errors.Is(err, ErrPaymentPending) {
		t.Fatalf("pending checkout: %v", err)
	}
	if _, err := s.CancelOrder(ctx, buyer, pending.ID); !errors.Is(err, ErrPaymentUnavailable) {
		t.Fatalf("canceled without a host cancellation port: %v", err)
	}
	canceler := &cancellablePayments{testPayments: payments, unknown: true}
	reopened, err := Open(ctx, cfg, Options{Payments: canceler})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.CancelOrder(ctx, other, pending.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("another buyer canceled the order: %v", err)
	}
	if _, err := reopened.CancelOrder(ctx, buyer, pending.ID); !errors.Is(err, ErrPaymentPending) {
		t.Fatalf("unknown cancellation became final: %v", err)
	}
	view, err := reopened.Product(ctx, buyer, p.ID)
	if err != nil || view.Available != 0 {
		t.Fatal("unknown cancellation released reserved stock")
	}
	canceler.unknown = false
	result, err := reopened.CancelOrder(ctx, buyer, pending.ID)
	if err != nil || result.State != Rejected || len(result.Parts) != 0 {
		t.Fatalf("durable cancellation: %+v %v", result, err)
	}
	view, err = reopened.Product(ctx, buyer, p.ID)
	if err != nil || view.Available != 1 {
		t.Fatal("durable cancellation retained reserved stock")
	}
	if _, err := reopened.ResumeOrder(ctx, buyer, pending.ID); !errors.Is(err, ErrPaymentRejected) {
		t.Fatalf("canceled order resumed payment: %v", err)
	}
	if payments.authorizeCalls != 1 || payments.completeCalls != 0 {
		t.Fatal("cancellation changed payment effects")
	}
}
