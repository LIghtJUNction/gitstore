// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
// Package gitstore owns a private Git-backed catalogue, vouchers, encrypted
// inventory and delivery receipts. Core or another trusted payment adapter owns funds.
package gitstore

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalid            = errors.New("gitstore_invalid_request")
	ErrForbidden          = errors.New("gitstore_forbidden")
	ErrUnauthorized       = errors.New("gitstore_unauthorized")
	ErrNotFound           = errors.New("gitstore_not_found")
	ErrConflict           = errors.New("gitstore_conflict")
	ErrUnavailable        = errors.New("gitstore_unavailable")
	ErrSoldOut            = errors.New("gitstore_sold_out")
	ErrExpired            = errors.New("gitstore_voucher_expired")
	ErrRevoked            = errors.New("gitstore_voucher_revoked")
	ErrCapacity           = errors.New("gitstore_capacity_reached")
	ErrPaymentUnavailable = errors.New("gitstore_payments_unavailable")
	ErrPaymentPending     = errors.New("gitstore_payment_pending")
	ErrPaymentRejected    = errors.New("gitstore_payment_rejected")
)

const (
	maxStateBytes             = 16 << 20
	maxItemBytes              = 32 << 10
	maxImportBytes            = 1 << 20
	maxBatch                  = 1000
	maxQuantity               = 100
	DefaultMaxFileBytes int64 = 16 << 20
	MaxFileBytesLimit   int64 = 64 << 20
	PendingPayment            = "pending_payment"
	PendingSettlement         = "delivered_pending_settlement"
	Fulfilled                 = "fulfilled"
	Rejected                  = "rejected"
)

// Actor must come from the host's current authentication check. Recipient is
// fetched from that same account's trusted profile. Credential is never persisted.
type Actor struct {
	ID         int64  `json:"-"`
	Recipient  string `json:"-"`
	Credential string `json:"-"`
}

type Config struct {
	Path         string
	Identity     string
	MaxFileBytes int64
}

type Options struct{ Payments PaymentAuthorizer }

// PaymentAuthorizer must durably bind idempotency to the frozen order and return
// the same result for a retry. Authorize reserves escrow. Complete consumes that
// original grant after Git has committed delivery. Errors are unknown outcomes.
// Complete must need no current user credential and must never create a new charge.
type PaymentAuthorizer interface {
	Authorize(context.Context, Actor, FrozenOrder) (PaymentReceipt, error)
	Complete(context.Context, FrozenOrder, PaymentReceipt, string) (PaymentReceipt, error)
}

// PaymentQuoter reports the host's currently available method and frozen fee.
// A paid order is unavailable unless both quote and escrow ports are supplied.
type PaymentQuoter interface {
	Quote(context.Context, Actor, FrozenOrder) (PaymentQuote, error)
}

type PaymentMethod struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

type PaymentMethodProvider interface {
	Methods(context.Context, Actor, int64) ([]PaymentMethod, error)
}

// Query reads the original durable authorization without authorizing a new
// payment. Missing or unknown results leave the order pending.
type PaymentQuerier interface {
	Query(context.Context, FrozenOrder) (PaymentReceipt, error)
}

// Cancel may reject only after the financial host guarantees that this exact
// command can never succeed. Unknown external checkout outcomes stay pending.
type PaymentCanceler interface {
	Cancel(context.Context, Actor, FrozenOrder) (PaymentReceipt, error)
}

type PaymentQuote struct {
	FeeAmount           int64  `json:"fee_amount"`
	SellerAmount        int64  `json:"seller_amount"`
	Reference           string `json:"reference"`
	ExpiresAt           int64  `json:"expires_at"`
	ProviderAmountMinor int64  `json:"provider_amount_minor,omitempty"`
	ProviderCurrency    string `json:"provider_currency,omitempty"`
}

type Quote struct {
	ProductID           string `json:"product_id"`
	Quantity            int    `json:"quantity"`
	PaymentMethod       string `json:"payment_method"`
	Subtotal            Price  `json:"subtotal"`
	Total               Price  `json:"total"`
	Fee                 Price  `json:"fee"`
	SellerNet           Price  `json:"seller_net"`
	QuoteID             string `json:"quote_id"`
	ExpiresAt           int64  `json:"expires_at"`
	ProviderAmountMinor int64  `json:"provider_amount_minor,omitempty"`
	ProviderCurrency    string `json:"provider_currency,omitempty"`
}

type Price struct {
	Amount int64  `json:"amount"`
	Unit   string `json:"unit"`
}

func (p Price) valid() bool {
	if p.Amount < 0 {
		return false
	}
	if p.Unit == "credits" {
		return true
	}
	if p.Amount == 0 && p.Unit == "" {
		return true
	}
	if len(p.Unit) != 3 {
		return false
	}
	for _, c := range p.Unit {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

type Product struct {
	ID             string   `json:"id"`
	OwnerID        int64    `json:"owner_id"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Kind           string   `json:"kind"`
	Price          Price    `json:"price"`
	PaymentMethods []string `json:"payment_methods"`
	Published      bool     `json:"published"`
	CreatedAt      int64    `json:"created_at"`
	UpdatedAt      int64    `json:"updated_at"`
}

// Steps are bounded data, never executable commands. Each step is applied once
// per order unit. unique_stock consumes a different imported item for every unit.
type Step struct {
	Type   string `json:"type"`
	Text   string `json:"text,omitempty"`
	FileID string `json:"file_id,omitempty"`
}

type ProductInput struct {
	ID             string   `json:"id,omitempty"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Price          Price    `json:"price"`
	PaymentMethods []string `json:"payment_methods"`
	Steps          []Step   `json:"steps"`
	Published      bool     `json:"published"`
	RequestKey     string   `json:"request_key"`
}

type Listing struct {
	Product
	// Available is -1 when the workflow does not consume finite stock.
	Available int `json:"available"`
}

type ProductPage struct {
	Items []Listing `json:"items"`
	Next  string    `json:"next,omitempty"`
}

type StockInput struct {
	RequestKey string   `json:"request_key"`
	Items      []string `json:"items"`
}
type StockResult struct {
	ProductID string   `json:"product_id"`
	ItemIDs   []string `json:"item_ids"`
	Added     int      `json:"added"`
}
type VoucherInput struct {
	RequestKey string `json:"request_key"`
	Quantity   int    `json:"quantity"`
	Count      int    `json:"count"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}
type VoucherCode struct {
	ID   string `json:"id"`
	Code string `json:"code"`
}
type VoucherBatch struct {
	ProductID string        `json:"product_id"`
	Quantity  int           `json:"quantity"`
	ExpiresAt int64         `json:"expires_at,omitempty"`
	Vouchers  []VoucherCode `json:"vouchers"`
}
type RedemptionInput struct {
	Code       string `json:"code"`
	RequestKey string `json:"request_key"`
}
type OrderInput struct {
	ProductID     string `json:"product_id"`
	Quantity      int    `json:"quantity"`
	PaymentMethod string `json:"payment_method,omitempty"`
	QuoteID       string `json:"quote_id,omitempty"`
	RequestKey    string `json:"request_key"`
}

type File struct {
	ID          string `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
}
type UploadInput struct {
	Filename    string
	ContentType string
	Data        []byte
	RequestKey  string
}
type Download struct {
	File
	Data []byte `json:"-"`
}

type FrozenOrder struct {
	ID             string `json:"id"`
	ProductID      string `json:"product_id"`
	ProductTitle   string `json:"product_title"`
	SellerID       int64  `json:"seller_id"`
	BuyerID        int64  `json:"buyer_id"`
	Quantity       int    `json:"quantity"`
	Total          Price  `json:"total"`
	PaymentMethod  string `json:"payment_method"`
	FeeAmount      int64  `json:"fee_amount"`
	SellerAmount   int64  `json:"seller_amount"`
	QuoteReference string `json:"quote_reference,omitempty"`
	CreatedAt      int64  `json:"created_at"`
}

type PaymentReceipt struct {
	OrderID      string `json:"order_id"`
	Amount       int64  `json:"amount"`
	Unit         string `json:"unit"`
	Outcome      string `json:"outcome"`
	Reference    string `json:"reference"`
	CommandHash  string `json:"command_hash"`
	FeeAmount    int64  `json:"fee_amount"`
	SellerAmount int64  `json:"seller_amount"`
	CheckoutURL  string `json:"checkout_url,omitempty"`
}

type Order struct {
	FrozenOrder
	State      string `json:"state"`
	Method     string `json:"method"`
	Recipient  string `json:"recipient"`
	Ciphertext string `json:"age_ciphertext,omitempty"`
}

type DeliveryPart struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
	File *File  `json:"file,omitempty"`
}

// Parts are plaintext in memory and in the authenticated response only.
type Delivery struct {
	Order
	CheckoutURL string         `json:"checkout_url,omitempty"`
	Parts       []DeliveryPart `json:"parts"`
}
type OrderPage struct {
	Items []Order `json:"items"`
	Next  string  `json:"next,omitempty"`
}

type storedProduct struct {
	Product
	Plan         string `json:"age_workflow"`
	StockPerUnit int    `json:"stock_per_unit"`
}
type stockItem struct {
	ID          string `json:"id"`
	ProductID   string `json:"product_id"`
	Fingerprint string `json:"fingerprint"`
	Ciphertext  string `json:"age_ciphertext"`
	OrderID     string `json:"order_id,omitempty"`
}
type voucher struct {
	ID        string `json:"id"`
	ProductID string `json:"product_id"`
	Quantity  int    `json:"quantity"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
	OrderID   string `json:"order_id,omitempty"`
}
type storedOrder struct {
	Order
	VoucherID     string         `json:"voucher_id,omitempty"`
	StockIDs      []string       `json:"stock_ids"`
	Plan          string         `json:"age_workflow"`
	RequestHash   string         `json:"request_hash"`
	Payment       PaymentReceipt `json:"payment"`
	Settlement    PaymentReceipt `json:"settlement"`
	DeliveryRef   string         `json:"delivery_ref,omitempty"`
	Checkout      string         `json:"age_checkout,omitempty"`
	CapacityBytes int            `json:"capacity_bytes,omitempty"`
}
type storedFile struct {
	File
	OwnerID int64  `json:"owner_id"`
	OrderID string `json:"order_id,omitempty"`
	Blob    string `json:"blob"`
}
type command struct {
	Hash   string `json:"hash"`
	Result string `json:"age_result"`
}
type state struct {
	Version   int                      `json:"version"`
	Recipient string                   `json:"fulfillment_recipient"`
	Products  map[string]storedProduct `json:"products"`
	Stock     map[string]stockItem     `json:"stock"`
	Vouchers  map[string]voucher       `json:"vouchers"`
	Orders    map[string]storedOrder   `json:"orders"`
	Files     map[string]storedFile    `json:"files"`
	Commands  map[string]command       `json:"commands"`
}

func newState(recipient string) *state {
	return &state{Version: 1, Recipient: recipient, Products: map[string]storedProduct{}, Stock: map[string]stockItem{}, Vouchers: map[string]voucher{}, Orders: map[string]storedOrder{}, Files: map[string]storedFile{}, Commands: map[string]command{}}
}
func textValid(value string, max int, allowEmpty bool) bool {
	return (allowEmpty || strings.TrimSpace(value) != "") && len(value) <= max && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}
func keyValid(value string) bool {
	return textValid(value, 128, false) && value == strings.TrimSpace(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}
func idValid(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func pageValid(after string, limit int) bool {
	return (after == "" || idValid(after)) && limit > 0 && limit <= 100
}
