// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func newStore(t *testing.T, payments PaymentAuthorizer) (*Service, Config) {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "data.git")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "init", "--bare", "--initial-branch=main", path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, output)
	}
	cfg := Config{Path: path, Identity: identity.String(), MaxFileBytes: 4096}
	service, err := Open(context.Background(), cfg, Options{Payments: payments})
	if err != nil {
		t.Fatal(err)
	}
	return service, cfg
}
func user(t *testing.T, id int64) (Actor, *age.X25519Identity) {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return Actor{ID: id, Recipient: identity.Recipient().String(), Credential: "synthetic-user-session-never-persist"}, identity
}
func product(t *testing.T, s *Service, seller Actor, price int64, steps ...Step) Product {
	t.Helper()
	value, err := s.SaveProduct(context.Background(), seller, ProductInput{Title: "Example product", Description: "Example description", Price: Price{Amount: price, Unit: "credits"}, Published: true, Steps: steps, RequestKey: "create-product"})
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func issue(t *testing.T, s *Service, seller Actor, id, key string, count int) VoucherBatch {
	t.Helper()
	batch, err := s.IssueVouchers(context.Background(), seller, id, VoucherInput{RequestKey: key, Quantity: 1, Count: count})
	if err != nil {
		t.Fatal(err)
	}
	return batch
}

func TestRedeemCommitsOnceAndReopensWithBuyerEncryption(t *testing.T) {
	ctx := context.Background()
	s, cfg := newStore(t, nil)
	seller, _ := user(t, 1)
	buyer, buyerKey := user(t, 2)
	other, _ := user(t, 3)
	p := product(t, s, seller, 0, Step{Type: "unique_stock"})
	secret := "UNIQUE-CARD-CONTENT-925619851"
	in := StockInput{RequestKey: "stock-one", Items: []string{secret}}
	stock, err := s.ImportStock(ctx, seller, p.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := s.ImportStock(ctx, seller, p.ID, in)
	if err != nil || replay.ItemIDs[0] != stock.ItemIDs[0] {
		t.Fatalf("stock replay: %+v %v", replay, err)
	}
	in.Items = []string{"changed"}
	if _, err = s.ImportStock(ctx, seller, p.ID, in); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed stock key: %v", err)
	}
	batch := issue(t, s, seller, p.ID, "batch-one", 1)
	batchReplay := issue(t, s, seller, p.ID, "batch-one", 1)
	if batchReplay.Vouchers[0] != batch.Vouchers[0] {
		t.Fatal("voucher response-loss replay changed bearer")
	}
	request := RedemptionInput{Code: batch.Vouchers[0].Code, RequestKey: "redeem-one"}
	delivery, err := s.Redeem(ctx, buyer, request)
	if err != nil || delivery.State != Fulfilled || len(delivery.Parts) != 1 || delivery.Parts[0].Text != secret {
		t.Fatalf("redeem: %+v %v", delivery, err)
	}
	opened, err := age.Decrypt(armor.NewReader(strings.NewReader(delivery.Ciphertext)), buyerKey)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := io.ReadAll(opened)
	if err != nil || !bytes.Contains(plaintext, []byte(secret)) {
		t.Fatalf("buyer could not open committed age envelope: %v", err)
	}
	restarted, err := Open(ctx, cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := restarted.Redeem(ctx, buyer, request)
	if err != nil || again.ID != delivery.ID || again.Ciphertext != delivery.Ciphertext {
		t.Fatalf("restart replay changed delivery: %v", err)
	}
	if _, err = restarted.Redeem(ctx, other, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-user code replay: %v", err)
	}
	if _, err = restarted.Delivery(ctx, other, delivery.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-user receipt read: %v", err)
	}
	request.RequestKey = "different-key"
	if _, err = restarted.Redeem(ctx, buyer, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("voucher sent twice: %v", err)
	}
	if _, err = restarted.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "reimport", Items: []string{secret}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("used card was accepted into stock again: %v", err)
	}
	view, err := restarted.Product(ctx, buyer, p.ID)
	if err != nil || view.Available != 0 {
		t.Fatalf("inventory after replay: %+v %v", view, err)
	}
	assertGitHistoryLacks(t, s, secret, batch.Vouchers[0].Code, buyer.Credential, cfg.Identity)
}

func TestSoldOutExpiryAndRevocationLeaveVoucherUnconsumed(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, nil)
	seller, _ := user(t, 10)
	buyer, _ := user(t, 11)
	p := product(t, s, seller, 0, Step{Type: "unique_stock"})
	batch := issue(t, s, seller, p.ID, "batch", 3)
	input := RedemptionInput{Code: batch.Vouchers[0].Code, RequestKey: "try-stock"}
	if _, err := s.Redeem(ctx, buyer, input); !errors.Is(err, ErrSoldOut) {
		t.Fatalf("empty stock: %v", err)
	}
	if _, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "add-stock", Items: []string{"one-secret", "two-secret"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(ctx, buyer, input); err != nil {
		t.Fatalf("sold-out attempt consumed entitlement: %v", err)
	}
	if err := s.RevokeVoucher(ctx, seller, p.ID, batch.Vouchers[1].ID, "revoke"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(ctx, buyer, RedemptionInput{Code: batch.Vouchers[1].Code, RequestKey: "revoked"}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked voucher: %v", err)
	}
	// Commit a past-expiry fixture without sleeping or weakening the clock check.
	if err := s.mutate(ctx, func(st *state) (bool, error) {
		v := st.Vouchers[batch.Vouchers[2].ID]
		v.ExpiresAt = time.Now().Unix() - 1
		st.Vouchers[v.ID] = v
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(ctx, buyer, RedemptionInput{Code: batch.Vouchers[2].Code, RequestKey: "expired"}); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired voucher: %v", err)
	}
	st, _, err := s.read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Vouchers[batch.Vouchers[1].ID].OrderID != "" || st.Vouchers[batch.Vouchers[2].ID].OrderID != "" {
		t.Fatal("invalid voucher attempts created orders")
	}
}

func TestIndependentInstancesDoNotOversell(t *testing.T) {
	ctx := context.Background()
	first, cfg := newStore(t, nil)
	seller, _ := user(t, 20)
	buyer, _ := user(t, 21)
	second, err := Open(ctx, cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	p := product(t, first, seller, 0, Step{Type: "unique_stock"})
	_, err = first.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "inventory", Items: []string{"alpha-code", "beta-code", "gamma-code", "delta-code"}})
	if err != nil {
		t.Fatal(err)
	}
	batch := issue(t, first, seller, p.ID, "contenders", 12)
	results := make(chan Delivery, 12)
	failures := make(chan error, 12)
	var wg sync.WaitGroup
	for i := range batch.Vouchers {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			service := first
			if index%2 == 1 {
				service = second
			}
			value, err := service.Redeem(ctx, buyer, RedemptionInput{Code: batch.Vouchers[index].Code, RequestKey: fmt.Sprintf("purchase-%d", index)})
			if err != nil {
				failures <- err
				return
			}
			results <- value
		}(i)
	}
	wg.Wait()
	close(results)
	close(failures)
	used := map[string]bool{}
	for result := range results {
		if len(result.Parts) != 1 || used[result.Parts[0].Text] {
			t.Fatal("a finite card was delivered more than once")
		}
		used[result.Parts[0].Text] = true
	}
	for err := range failures {
		if !errors.Is(err, ErrSoldOut) {
			t.Fatalf("unexpected contender failure: %v", err)
		}
	}
	if len(used) != 4 {
		t.Fatalf("delivered %d of 4 units", len(used))
	}
	st, _, err := first.read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Orders) != 4 {
		t.Fatalf("committed %d orders for 4 items", len(st.Orders))
	}
}

func assertGitHistoryLacks(t *testing.T, s *Service, secrets ...string) {
	t.Helper()
	raw, err := s.git(context.Background(), nil, "rev-list", "--objects", "--all")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		id := strings.Fields(line)[0]
		kind, err := s.git(context.Background(), nil, "cat-file", "-t", id)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(kind)) != "blob" && strings.TrimSpace(string(kind)) != "commit" {
			continue
		}
		content, err := s.git(context.Background(), nil, "cat-file", "-p", id)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if bytes.Contains(content, []byte(secret)) {
				t.Fatal("Git history contains plaintext secret")
			}
		}
	}
}

type testPayments struct {
	mu             sync.Mutex
	authorized     map[string]PaymentReceipt
	completed      map[string]PaymentReceipt
	requests       map[string]FrozenOrder
	authorizeCalls int
	completeCalls  int
	queryCalls     int
	loseAuthorize  bool
	loseComplete   bool
	reject         bool
	external       bool
	beforeComplete func(FrozenOrder, string) error
}

func (p *testPayments) Methods(context.Context, Actor, int64) ([]PaymentMethod, error) {
	return []PaymentMethod{{ID: "balance", Label: "Balance", Kind: "balance"}, {ID: "merchant", Label: "Merchant checkout", Kind: "seller"}}, nil
}

func (p *testPayments) Query(_ context.Context, order FrozenOrder) (PaymentReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queryCalls++
	result, ok := p.authorized[order.ID]
	if !ok {
		return PaymentReceipt{}, ErrPaymentPending
	}
	if p.requests[order.ID] != order {
		return PaymentReceipt{}, ErrConflict
	}
	return result, nil
}
func (p *testPayments) Quote(_ context.Context, _ Actor, order FrozenOrder) (PaymentQuote, error) {
	quote := PaymentQuote{FeeAmount: order.Total.Amount / 10, SellerAmount: order.Total.Amount - order.Total.Amount/10, Reference: "reviewed-core-quote", ExpiresAt: time.Now().Unix() + 300}
	if p.external {
		quote.ProviderAmountMinor = 123
		quote.ProviderCurrency = "CNY"
	}
	return quote, nil
}
func paymentReceipt(order FrozenOrder, kind, outcome string) PaymentReceipt {
	return PaymentReceipt{OrderID: order.ID, Amount: order.Total.Amount, Unit: order.Total.Unit, Outcome: outcome, Reference: kind + "-reference", CommandHash: kind + "-command-hash", FeeAmount: order.FeeAmount, SellerAmount: order.SellerAmount}
}
func (p *testPayments) Authorize(_ context.Context, actor Actor, order FrozenOrder) (PaymentReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.authorizeCalls++
	if actor.ID != order.BuyerID || actor.Credential == "" {
		return PaymentReceipt{}, ErrForbidden
	}
	if p.authorized == nil {
		p.authorized = map[string]PaymentReceipt{}
		p.requests = map[string]FrozenOrder{}
	}
	if prior, ok := p.authorized[order.ID]; ok {
		if p.requests[order.ID] != order {
			return PaymentReceipt{}, ErrConflict
		}
		return prior, nil
	}
	outcome := "succeeded"
	if p.reject {
		outcome = "rejected"
	}
	if p.external {
		outcome = "pending"
	}
	result := paymentReceipt(order, "pay", outcome)
	if p.external {
		result.CheckoutURL = "https://checkout.example/session/private-checkout-token"
	}
	p.authorized[order.ID] = result
	p.requests[order.ID] = order
	if p.loseAuthorize {
		p.loseAuthorize = false
		return PaymentReceipt{}, errors.New("synthetic lost authorization ACK")
	}
	return result, nil
}
func (p *testPayments) Complete(_ context.Context, order FrozenOrder, payment PaymentReceipt, deliveryRef string) (PaymentReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.completeCalls++
	if p.beforeComplete != nil {
		if err := p.beforeComplete(order, deliveryRef); err != nil {
			return PaymentReceipt{}, err
		}
	}
	if payment.Outcome != "succeeded" || payment.OrderID != order.ID || deliveryRef == "" {
		return PaymentReceipt{}, ErrConflict
	}
	if p.completed == nil {
		p.completed = map[string]PaymentReceipt{}
	}
	if result, ok := p.completed[order.ID]; ok {
		return result, nil
	}
	result := paymentReceipt(order, "capture", "succeeded")
	p.completed[order.ID] = result
	if p.loseComplete {
		p.loseComplete = false
		return PaymentReceipt{}, errors.New("synthetic lost capture ACK")
	}
	return result, nil
}

func TestEscrowResponseLossPersistsDeliveryAndRecoversOriginalGrant(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{loseAuthorize: true, loseComplete: true}
	s, cfg := newStore(t, payments)
	seller, _ := user(t, 30)
	buyer, _ := user(t, 31)
	p := product(t, s, seller, 100, Step{Type: "unique_stock"})
	_, err := s.ImportStock(ctx, seller, p.ID, StockInput{RequestKey: "stock", Items: []string{"paid-unit"}})
	if err != nil {
		t.Fatal(err)
	}
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	if quote.Fee.Amount != 10 || quote.SellerNet.Amount != 90 {
		t.Fatal("host quote was changed")
	}
	input := OrderInput{ProductID: p.ID, Quantity: 1, PaymentMethod: "balance", QuoteID: quote.QuoteID, RequestKey: "checkout"}
	pending, err := s.CreateOrder(ctx, buyer, input)
	if !errors.Is(err, ErrPaymentPending) || pending.State != PendingPayment {
		t.Fatalf("lost pay ACK: %+v %v", pending, err)
	}
	payments.beforeComplete = func(order FrozenOrder, ref string) error {
		st, _, err := s.read(ctx)
		if err != nil {
			return err
		}
		saved := st.Orders[order.ID]
		if saved.State != PendingSettlement || saved.Ciphertext == "" || saved.DeliveryRef != ref || saved.Payment.Outcome != "succeeded" {
			return errors.New("capture started before durable delivery")
		}
		return nil
	}
	pending, err = s.CreateOrder(ctx, buyer, input)
	if !errors.Is(err, ErrPaymentPending) || pending.State != PendingSettlement || pending.Parts[0].Text != "paid-unit" {
		t.Fatalf("lost capture ACK: %+v %v", pending, err)
	}
	reopened, err := Open(ctx, cfg, Options{Payments: payments})
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Recover(ctx, 20); err != nil {
		t.Fatal(err)
	}
	delivered, err := reopened.Delivery(ctx, buyer, pending.ID)
	if err != nil || delivered.State != Fulfilled || delivered.Ciphertext != pending.Ciphertext {
		t.Fatalf("recovery changed delivery: %+v %v", delivered, err)
	}
	replay, err := reopened.CreateOrder(ctx, buyer, input)
	if err != nil || replay.ID != delivered.ID {
		t.Fatalf("checkout replay: %v", err)
	}
	payments.mu.Lock()
	defer payments.mu.Unlock()
	if len(payments.authorized) != 1 || len(payments.completed) != 1 || payments.authorizeCalls != 2 || payments.completeCalls != 2 {
		t.Fatalf("money effects duplicated: pay=%d capture=%d calls=%d/%d", len(payments.authorized), len(payments.completed), payments.authorizeCalls, payments.completeCalls)
	}
	assertGitHistoryLacks(t, s, buyer.Credential, "paid-unit")
}

func TestPriceChangeRejectsOldQuoteBeforeAnyPayment(t *testing.T) {
	ctx := context.Background()
	payments := &testPayments{}
	s, _ := newStore(t, payments)
	seller, _ := user(t, 40)
	buyer, _ := user(t, 41)
	p := product(t, s, seller, 100, Step{Type: "text", Text: "hello"})
	quote, err := s.Quote(ctx, buyer, p.ID, 1, "balance")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.SaveProduct(ctx, seller, ProductInput{ID: p.ID, Title: p.Title, Price: Price{Amount: 200, Unit: "credits"}, Steps: []Step{{Type: "text", Text: "hello"}}, Published: true, RequestKey: "reprice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, QuoteID: quote.QuoteID, RequestKey: "old-quote"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("old quote accepted: %v", err)
	}
	if payments.authorizeCalls != 0 {
		t.Fatal("price mismatch reached funds")
	}
	if _, err = s.CreateOrder(ctx, buyer, OrderInput{ProductID: p.ID, Quantity: 1, RequestKey: "no-quote"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unconfirmed payment accepted: %v", err)
	}
}

func TestHTTPFileTextAndUniqueStockEndToEnd(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, nil)
	seller, _ := user(t, 50)
	buyer, _ := user(t, 51)
	other, _ := user(t, 52)
	actors := map[string]Actor{"seller": seller, "buyer": buyer, "other": other}
	handler := NewHandler(s, func(_ context.Context, r *http.Request) (Actor, error) {
		actor, ok := actors[r.Header.Get("Authorization")]
		if !ok {
			return Actor{}, ErrUnauthorized
		}
		return actor, nil
	})
	call := func(method, path, who string, input any) (*httptest.ResponseRecorder, json.RawMessage) {
		t.Helper()
		var body io.Reader
		if input != nil {
			raw, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			body = bytes.NewReader(raw)
		}
		request := httptest.NewRequest(method, path, body)
		request.Header.Set("Authorization", who)
		if input != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var envelope struct {
			Data json.RawMessage `json:"data"`
		}
		_ = json.Unmarshal(response.Body.Bytes(), &envelope)
		return response, envelope.Data
	}
	binary := []byte{'P', 'K', 0, 1, 2, 3, 4, 255}
	upload := httptest.NewRequest(http.MethodPost, "/files?filename=manual.zip&content_type=application%2Fzip", bytes.NewReader(binary))
	upload.Header.Set("Authorization", "seller")
	upload.Header.Set("Idempotency-Key", "file-upload")
	uploaded := httptest.NewRecorder()
	handler.ServeHTTP(uploaded, upload)
	if uploaded.Code != 200 {
		t.Fatalf("upload: %d %s", uploaded.Code, uploaded.Body.String())
	}
	var envelope struct {
		Data File `json:"data"`
	}
	if err := json.Unmarshal(uploaded.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	creation := ProductInput{Title: "Complete package", Price: Price{Unit: "credits"}, Published: true, RequestKey: "listing", Steps: []Step{{Type: "text", Text: "private instructions"}, {Type: "file", FileID: envelope.Data.ID}, {Type: "unique_stock"}}}
	response, raw := call("POST", "/products", "seller", creation)
	if response.Code != 200 {
		t.Fatalf("listing: %s", response.Body.String())
	}
	var p Product
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	response, _ = call("POST", "/products/"+p.ID+"/stock", "seller", StockInput{RequestKey: "unit", Items: []string{"private-activation-code"}})
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	response, raw = call("POST", "/products/"+p.ID+"/vouchers", "seller", VoucherInput{Quantity: 1, Count: 1, RequestKey: "voucher"})
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	var batch VoucherBatch
	_ = json.Unmarshal(raw, &batch)
	response, raw = call("POST", "/redeem", "buyer", RedemptionInput{Code: batch.Vouchers[0].Code, RequestKey: "pickup"})
	if response.Code != 200 {
		t.Fatalf("redeem: %s", response.Body.String())
	}
	var delivered Delivery
	if err := json.Unmarshal(raw, &delivered); err != nil {
		t.Fatal(err)
	}
	if len(delivered.Parts) != 3 || delivered.Parts[0].Text != "private instructions" || delivered.Parts[2].Text != "private-activation-code" || delivered.Parts[1].File == nil {
		t.Fatal("workflow did not deliver text, file and unique stock")
	}
	fileID := delivered.Parts[1].File.ID
	download := httptest.NewRequest("GET", "/orders/"+delivered.ID+"/files/"+fileID, nil)
	download.Header.Set("Authorization", "buyer")
	received := httptest.NewRecorder()
	handler.ServeHTTP(received, download)
	if received.Code != 200 || !bytes.Equal(received.Body.Bytes(), binary) || !strings.HasPrefix(received.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("file delivery: %d %q", received.Code, received.Body.Bytes())
	}
	download.Header.Set("Authorization", "other")
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, download)
	if denied.Code != 403 {
		t.Fatalf("cross-account file read: %d", denied.Code)
	}
	response, _ = call("POST", "/redeem", "buyer", map[string]any{"code": batch.Vouchers[0].Code, "request_key": "pickup", "paid": true, "recipient": other.Recipient})
	if response.Code != 400 {
		t.Fatal("client payment/recipient assertion accepted")
	}
	response, raw = call("GET", "/orders/lookup?kind=redeem&request_key=pickup", "buyer", nil)
	if response.Code != 200 || !bytes.Contains(raw, []byte(delivered.ID)) {
		t.Fatal("request-key recovery failed")
	}
	response, _ = call("GET", "/orders", "", nil)
	if response.Code != 401 {
		t.Fatalf("missing authentication: %d", response.Code)
	}
	if _, err := s.UploadFile(ctx, seller, UploadInput{Filename: "../secret", ContentType: "text/plain", Data: []byte("x"), RequestKey: "bad-name"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsafe filename: %v", err)
	}
	assertGitHistoryLacks(t, s, "private instructions", "private-activation-code", batch.Vouchers[0].Code)
}

func TestOpenRequiresExplicitPrivateBareRepositoryAndCorrectKey(t *testing.T) {
	ctx := context.Background()
	s, cfg := newStore(t, nil)
	seller, _ := user(t, 60)
	_ = product(t, s, seller, 0, Step{Type: "text", Text: "sealed"})
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	wrong := cfg
	wrong.Identity = other.String()
	if _, err = Open(ctx, wrong, Options{}); err == nil {
		t.Fatal("wrong custody key accepted")
	}
	missing := cfg
	missing.Path = filepath.Join(t.TempDir(), "missing.git")
	if _, err = Open(ctx, missing, Options{}); err == nil {
		t.Fatal("startup implicitly initialized Git")
	}
	if _, err = os.Stat(missing.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("startup wrote missing repository")
	}
	if err = os.Chmod(cfg.Path, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(ctx, cfg, Options{}); err == nil {
		t.Fatal("publicly readable data directory accepted")
	}
}
