// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
)

type Authenticate func(context.Context, *http.Request) (Actor, error)

// NewHandler serves relative /products, /orders, /redeem and /files routes.
// Mount it under the host's prefix. Every request uses fresh host authentication.
// There is no route for acknowledging payments or supplying an age recipient.
func NewHandler(service *Service, authenticate Authenticate) http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, fn func(http.ResponseWriter, *http.Request, Actor)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if service == nil || authenticate == nil {
				respond(w, nil, ErrUnavailable)
				return
			}
			actor, err := authenticate(r.Context(), r)
			if err != nil {
				respond(w, nil, err)
				return
			}
			if actor.ID <= 0 {
				respond(w, nil, ErrUnauthorized)
				return
			}
			fn(w, r, actor)
		})
	}
	route("GET /config", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r, "seller_id") {
			respond(w, nil, ErrInvalid)
			return
		}
		sellerID := actor.ID
		if raw := r.URL.Query().Get("seller_id"); raw != "" {
			var err error
			sellerID, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || sellerID <= 0 {
				respond(w, nil, ErrInvalid)
				return
			}
		}
		methods, err := service.PaymentMethods(r.Context(), actor, sellerID)
		if err != nil {
			respond(w, nil, err)
			return
		}
		_, quoted := service.payments.(PaymentQuoter)
		_, cancellation := service.payments.(PaymentCanceler)
		respond(w, map[string]any{"max_file_bytes": service.maxFileBytes, "workflow_steps": []string{"text", "file", "unique_stock"}, "payments_available": service.payments != nil && quoted && len(methods) > 0, "payment_methods": methods, "cancellation_available": cancellation}, nil)
	})
	route("GET /products", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r, "own", "after", "limit") {
			respond(w, nil, ErrInvalid)
			return
		}
		own := r.URL.Query().Get("own")
		if own != "" && own != "true" && own != "false" {
			respond(w, nil, ErrInvalid)
			return
		}
		after, limit, err := page(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.ListProducts(r.Context(), actor, own == "true", after, limit)
		respond(w, result, err)
	})
	route("POST /products", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in ProductInput
		if err := decode(w, r, &in, 1<<20); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.SaveProduct(r.Context(), actor, in)
		respond(w, result, err)
	})
	route("GET /products/{id}", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r) {
			respond(w, nil, ErrInvalid)
			return
		}
		result, err := service.Product(r.Context(), actor, r.PathValue("id"))
		respond(w, result, err)
	})
	route("GET /products/{id}/quote", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r, "quantity", "payment_method") {
			respond(w, nil, ErrInvalid)
			return
		}
		quantity, err := strconv.Atoi(r.URL.Query().Get("quantity"))
		if err != nil {
			respond(w, nil, ErrInvalid)
			return
		}
		result, err := service.Quote(r.Context(), actor, r.PathValue("id"), quantity, r.URL.Query().Get("payment_method"))
		respond(w, result, err)
	})
	route("POST /products/{id}/stock", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in StockInput
		if err := decode(w, r, &in, 2<<20); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.ImportStock(r.Context(), actor, r.PathValue("id"), in)
		respond(w, result, err)
	})
	route("POST /products/{id}/vouchers", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in VoucherInput
		if err := decode(w, r, &in, 4096); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.IssueVouchers(r.Context(), actor, r.PathValue("id"), in)
		respond(w, result, err)
	})
	route("POST /products/{id}/vouchers/{voucher}/revoke", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in struct {
			RequestKey string `json:"request_key"`
		}
		if err := decode(w, r, &in, 4096); err != nil {
			respond(w, nil, err)
			return
		}
		err := service.RevokeVoucher(r.Context(), actor, r.PathValue("id"), r.PathValue("voucher"), in.RequestKey)
		respond(w, map[string]bool{"revoked": err == nil}, err)
	})
	route("POST /redeem", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in RedemptionInput
		if err := decode(w, r, &in, 4096); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.Redeem(r.Context(), actor, in)
		respond(w, result, err)
	})
	route("POST /orders", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in OrderInput
		if err := decode(w, r, &in, 32768); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.CreateOrder(r.Context(), actor, in)
		respond(w, result, err)
	})
	route("GET /orders", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r, "after", "limit") {
			respond(w, nil, ErrInvalid)
			return
		}
		after, limit, err := page(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.ListOrders(r.Context(), actor, after, limit)
		respond(w, result, err)
	})
	route("GET /orders/lookup", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r, "request_key", "kind") {
			respond(w, nil, ErrInvalid)
			return
		}
		result, err := service.OrderByKey(r.Context(), actor, r.URL.Query().Get("kind"), r.URL.Query().Get("request_key"))
		respond(w, result, err)
	})
	route("GET /orders/{id}", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r) {
			respond(w, nil, ErrInvalid)
			return
		}
		result, err := service.Delivery(r.Context(), actor, r.PathValue("id"))
		respond(w, result, err)
	})
	route("POST /orders/{id}/retry", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in struct{}
		if err := decode(w, r, &in, 4096); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.ResumeOrder(r.Context(), actor, r.PathValue("id"))
		respond(w, result, err)
	})
	route("POST /orders/{id}/cancel", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		var in struct{}
		if err := decode(w, r, &in, 4096); err != nil {
			respond(w, nil, err)
			return
		}
		result, err := service.CancelOrder(r.Context(), actor, r.PathValue("id"))
		respond(w, result, err)
	})
	route("POST /files", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r, "filename", "content_type") {
			respond(w, nil, ErrInvalid)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, service.maxFileBytes))
		if err != nil {
			respond(w, nil, ErrCapacity)
			return
		}
		values := r.Header.Values("Idempotency-Key")
		if len(values) != 1 {
			respond(w, nil, ErrInvalid)
			return
		}
		result, err := service.UploadFile(r.Context(), actor, UploadInput{Filename: r.URL.Query().Get("filename"), ContentType: r.URL.Query().Get("content_type"), Data: body, RequestKey: values[0]})
		respond(w, result, err)
	})
	route("GET /orders/{order}/files/{file}", func(w http.ResponseWriter, r *http.Request, actor Actor) {
		if !queryAllowed(r) {
			respond(w, nil, ErrInvalid)
			return
		}
		result, err := service.Download(r.Context(), actor, r.PathValue("order"), r.PathValue("file"))
		if err != nil {
			respond(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", result.ContentType)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": result.Filename}))
		w.Header().Set("Content-Length", strconv.FormatInt(result.Size, 10))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(result.Data)
	})
	return mux
}

func page(r *http.Request) (string, int, error) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil {
			return "", 0, ErrInvalid
		}
	}
	after := r.URL.Query().Get("after")
	if !pageValid(after, limit) {
		return "", 0, ErrInvalid
	}
	return after, limit, nil
}
func queryAllowed(r *http.Request, allowed ...string) bool {
	for key, values := range r.URL.Query() {
		if len(values) != 1 {
			return false
		}
		found := false
		for _, candidate := range allowed {
			if key == candidate {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func decode(w http.ResponseWriter, r *http.Request, out any, limit int64) error {
	if !queryAllowed(r) {
		return ErrInvalid
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return ErrInvalid
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func respond(w http.ResponseWriter, value any, err error) {
	status := http.StatusOK
	body := map[string]any{"success": true, "data": value}
	if err != nil {
		code := ErrUnavailable.Error()
		switch {
		case errors.Is(err, ErrPaymentPending):
			status = http.StatusAccepted
			body["pending"] = true
		case errors.Is(err, ErrInvalid):
			status = http.StatusBadRequest
			code = ErrInvalid.Error()
		case errors.Is(err, ErrForbidden):
			status = http.StatusForbidden
			code = ErrForbidden.Error()
		case errors.Is(err, ErrUnauthorized):
			status = http.StatusUnauthorized
			code = ErrUnauthorized.Error()
		case errors.Is(err, ErrNotFound):
			status = http.StatusNotFound
			code = ErrNotFound.Error()
		case errors.Is(err, ErrCapacity):
			status = http.StatusRequestEntityTooLarge
			code = ErrCapacity.Error()
		case errors.Is(err, ErrConflict):
			status = http.StatusConflict
			code = ErrConflict.Error()
		case errors.Is(err, ErrSoldOut):
			status = http.StatusConflict
			code = ErrSoldOut.Error()
		case errors.Is(err, ErrExpired):
			status = http.StatusConflict
			code = ErrExpired.Error()
		case errors.Is(err, ErrRevoked):
			status = http.StatusConflict
			code = ErrRevoked.Error()
		case errors.Is(err, ErrPaymentRejected):
			status = http.StatusConflict
			code = ErrPaymentRejected.Error()
		case errors.Is(err, ErrPaymentUnavailable):
			status = http.StatusServiceUnavailable
			code = ErrPaymentUnavailable.Error()
		default:
			status = http.StatusServiceUnavailable
		}
		if status != http.StatusAccepted {
			body["success"] = false
			body["message"] = code
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
