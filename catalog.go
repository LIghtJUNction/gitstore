// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"
)

func (s *Service) SaveProduct(ctx context.Context, actor Actor, in ProductInput) (Product, error) {
	if actor.ID <= 0 || !keyValid(in.RequestKey) || (in.ID != "" && !idValid(in.ID)) || !textValid(in.Title, 200, false) || !textValid(in.Description, 8000, true) || !in.Price.valid() || len(in.Steps) < 1 || len(in.Steps) > 16 {
		return Product{}, ErrInvalid
	}
	if len(in.PaymentMethods) == 0 {
		in.PaymentMethods = []string{"balance"}
	}
	if len(in.PaymentMethods) > 16 {
		return Product{}, ErrInvalid
	}
	for i, method := range in.PaymentMethods {
		if !keyValid(method) || len(method) > 64 || strings.ContainsAny(method, " /\\") || slices.Contains(in.PaymentMethods[:i], method) {
			return Product{}, ErrInvalid
		}
	}
	if in.Price.Amount > 0 {
		methods, err := s.PaymentMethods(ctx, actor, actor.ID)
		if err != nil {
			return Product{}, err
		}
		for _, method := range in.PaymentMethods {
			if !slices.ContainsFunc(methods, func(item PaymentMethod) bool { return item.ID == method }) {
				return Product{}, ErrInvalid
			}
		}
	}
	id := in.ID
	if id == "" {
		id = s.hash("product", actor.ID, in.RequestKey)
	}
	commandID, hash := s.hash("save-product", actor.ID, in.RequestKey), s.hash("save-product-input", in)
	var result Product
	err := s.mutate(ctx, func(st *state) (bool, error) {
		if prior, ok := st.Products[id]; ok && prior.OwnerID != actor.ID {
			return false, ErrForbidden
		}
		if found, err := s.replay(st, commandID, hash, &result); found || err != nil {
			return false, err
		}
		stockPerUnit := 0
		for _, step := range in.Steps {
			switch step.Type {
			case "text":
				if !textValid(step.Text, maxItemBytes, false) || step.FileID != "" {
					return false, ErrInvalid
				}
			case "file":
				file, ok := st.Files[step.FileID]
				if !ok || file.OwnerID != actor.ID || file.OrderID != "" || step.Text != "" {
					return false, ErrInvalid
				}
			case "unique_stock":
				if step.Text != "" || step.FileID != "" {
					return false, ErrInvalid
				}
				stockPerUnit++
			default:
				return false, ErrInvalid
			}
		}
		raw, _ := json.Marshal(in.Steps)
		plan, err := s.seal(raw, nil)
		if err != nil {
			return false, err
		}
		now := time.Now().Unix()
		kind := "workflow"
		if len(in.Steps) == 1 {
			kind = in.Steps[0].Type
			if kind == "unique_stock" {
				kind = "code"
			}
		}
		result = Product{ID: id, OwnerID: actor.ID, Title: in.Title, Description: in.Description, Kind: kind, Price: in.Price, PaymentMethods: in.PaymentMethods, Published: in.Published, CreatedAt: now, UpdatedAt: now}
		if prior, ok := st.Products[id]; ok {
			result.CreatedAt = prior.CreatedAt
		}
		st.Products[id] = storedProduct{Product: result, Plan: plan, StockPerUnit: stockPerUnit}
		return true, s.remember(st, commandID, hash, result)
	})
	return result, err
}

func (s *Service) ImportStock(ctx context.Context, actor Actor, productID string, in StockInput) (StockResult, error) {
	if actor.ID <= 0 || !idValid(productID) || !keyValid(in.RequestKey) || len(in.Items) == 0 || len(in.Items) > maxBatch {
		return StockResult{}, ErrInvalid
	}
	size := 0
	for _, item := range in.Items {
		size += len(item)
		if !textValid(item, maxItemBytes, false) || size > maxImportBytes {
			return StockResult{}, ErrInvalid
		}
	}
	commandID, hash := s.hash("import-stock", actor.ID, in.RequestKey), s.hash("import-stock-input", productID, in.Items)
	var result StockResult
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
		result = StockResult{ProductID: productID, Added: len(in.Items), ItemIDs: make([]string, 0, len(in.Items))}
		for index, item := range in.Items {
			id := s.hash("stock", actor.ID, productID, in.RequestKey, index)
			if _, ok := st.Stock[id]; ok {
				return false, ErrConflict
			}
			fingerprint := s.hash("stock-content", productID, item)
			for _, existing := range st.Stock {
				if existing.ProductID == productID && existing.Fingerprint == fingerprint {
					return false, ErrConflict
				}
			}
			raw, _ := json.Marshal(stockPayload{ID: id, ProductID: productID, Text: item})
			ciphertext, err := s.seal(raw, nil)
			if err != nil {
				return false, err
			}
			st.Stock[id] = stockItem{ID: id, ProductID: productID, Fingerprint: fingerprint, Ciphertext: ciphertext}
			result.ItemIDs = append(result.ItemIDs, id)
		}
		return true, s.remember(st, commandID, hash, result)
	})
	return result, err
}

func (s *Service) ListProducts(ctx context.Context, actor Actor, own bool, after string, limit int) (ProductPage, error) {
	if !pageValid(after, limit) || own && actor.ID <= 0 {
		return ProductPage{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return ProductPage{}, err
	}
	ids := make([]string, 0, len(st.Products))
	for id, p := range st.Products {
		if id > after && (own && p.OwnerID == actor.ID || !own && p.Published) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	result := ProductPage{Items: []Listing{}}
	for _, id := range ids {
		if len(result.Items) == limit {
			result.Next = result.Items[len(result.Items)-1].ID
			break
		}
		result.Items = append(result.Items, listing(st, st.Products[id]))
	}
	return result, nil
}

func listing(st *state, product storedProduct) Listing {
	available := -1
	if product.StockPerUnit > 0 {
		available = 0
		for _, item := range st.Stock {
			if item.ProductID == product.ID && item.OrderID == "" {
				available++
			}
		}
		available /= product.StockPerUnit
	}
	return Listing{Product: product.Product, Available: available}
}

func (s *Service) Product(ctx context.Context, actor Actor, id string) (Listing, error) {
	if !idValid(id) {
		return Listing{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return Listing{}, err
	}
	product, ok := st.Products[id]
	if !ok || !product.Published && product.OwnerID != actor.ID {
		return Listing{}, ErrNotFound
	}
	return listing(st, product), nil
}
