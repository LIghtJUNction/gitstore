// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"encoding/json"
	"sort"
)

type stockPayload struct {
	ID        string `json:"id"`
	ProductID string `json:"product_id"`
	Text      string `json:"text"`
}
type deliveryPayload struct {
	OrderID   string         `json:"order_id"`
	BuyerID   int64          `json:"buyer_id"`
	ProductID string         `json:"product_id"`
	Recipient string         `json:"recipient"`
	Parts     []DeliveryPart `json:"parts"`
}

func reserveStock(st *state, product storedProduct, orderID string, quantity int) ([]string, error) {
	count := product.StockPerUnit * quantity
	ids := make([]string, 0, count)
	if count == 0 {
		return ids, nil
	}
	for id, item := range st.Stock {
		if item.ProductID == product.ID && item.OrderID == "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) < count {
		return nil, ErrSoldOut
	}
	ids = ids[:count]
	for _, id := range ids {
		item := st.Stock[id]
		item.OrderID = orderID
		st.Stock[id] = item
	}
	return ids, nil
}

func (s *Service) fulfill(ctx context.Context, st *state, order *storedOrder) error {
	recipient, err := parseRecipient(order.Recipient)
	if err != nil {
		return ErrUnavailable
	}
	raw, err := s.open(order.Plan, maxPlanBytes)
	if err != nil {
		return err
	}
	var steps []Step
	if json.Unmarshal(raw, &steps) != nil || len(steps) < 1 || len(steps) > 16 {
		return ErrUnavailable
	}
	parts := make([]DeliveryPart, 0, len(steps)*order.Quantity)
	stockPosition := 0
	for quantity := 0; quantity < order.Quantity; quantity++ {
		for _, step := range steps {
			switch step.Type {
			case "text":
				parts = append(parts, DeliveryPart{Type: "text", Text: step.Text})
			case "unique_stock":
				if stockPosition >= len(order.StockIDs) {
					return ErrUnavailable
				}
				id := order.StockIDs[stockPosition]
				stockPosition++
				item, ok := st.Stock[id]
				if !ok || item.OrderID != order.ID || item.ProductID != order.ProductID {
					return ErrConflict
				}
				plain, err := s.open(item.Ciphertext, maxStockPayloadBytes)
				if err != nil {
					return err
				}
				var payload stockPayload
				if json.Unmarshal(plain, &payload) != nil || payload.ID != id || payload.ProductID != order.ProductID {
					return ErrUnavailable
				}
				parts = append(parts, DeliveryPart{Type: "unique_stock", Text: payload.Text})
			case "file":
				original, ok := st.Files[step.FileID]
				if !ok || original.OwnerID != order.SellerID || original.OrderID != "" {
					return ErrUnavailable
				}
				id := s.hash("delivered-file", order.ID, original.ID)
				file, exists := st.Files[id]
				if !exists {
					data, err := s.readFile(ctx, original)
					if err != nil {
						return err
					}
					metadata := original.File
					metadata.ID = id
					plain, _ := json.Marshal(filePayload{File: metadata, OwnerID: order.BuyerID, OrderID: order.ID, Data: data})
					sealed, err := s.seal(plain, recipient)
					if err != nil {
						return err
					}
					blob, err := s.writeBlob(ctx, sealed)
					if err != nil {
						return err
					}
					file = storedFile{File: metadata, OwnerID: order.BuyerID, OrderID: order.ID, Blob: blob}
					st.Files[id] = file
				}
				if file.OwnerID != order.BuyerID || file.OrderID != order.ID {
					return ErrConflict
				}
				metadata := file.File
				parts = append(parts, DeliveryPart{Type: "file", File: &metadata})
			default:
				return ErrUnavailable
			}
		}
	}
	if stockPosition != len(order.StockIDs) {
		return ErrUnavailable
	}
	payload := deliveryPayload{OrderID: order.ID, BuyerID: order.BuyerID, ProductID: order.ProductID, Recipient: order.Recipient, Parts: parts}
	plain, _ := json.Marshal(payload)
	sealed, err := s.seal(plain, recipient)
	if err != nil {
		return err
	}
	order.Ciphertext = sealed
	order.DeliveryRef = s.hash("delivery", order.ID, sealed)
	order.Checkout = ""
	order.State = Fulfilled
	if order.Method == "provider" {
		order.State = PendingSettlement
	}
	return nil
}

func (s *Service) delivery(order storedOrder) (Delivery, error) {
	result := Delivery{Order: order.Order, Parts: []DeliveryPart{}}
	if order.Checkout != "" {
		plain, err := s.open(order.Checkout, 16384)
		if err != nil {
			return Delivery{}, err
		}
		var saved struct {
			OrderID string `json:"order_id"`
			URL     string `json:"url"`
		}
		if json.Unmarshal(plain, &saved) != nil || saved.OrderID != order.ID {
			return Delivery{}, ErrUnavailable
		}
		result.CheckoutURL = saved.URL
	}
	if order.Ciphertext == "" {
		return result, nil
	}
	plain, err := s.open(order.Ciphertext, maxQuantity*16*(maxItemBytes+512))
	if err != nil {
		return Delivery{}, err
	}
	var payload deliveryPayload
	if json.Unmarshal(plain, &payload) != nil || payload.OrderID != order.ID || payload.BuyerID != order.BuyerID || payload.ProductID != order.ProductID || payload.Recipient != order.Recipient || len(payload.Parts) == 0 {
		return Delivery{}, ErrUnavailable
	}
	result.Parts = payload.Parts
	return result, nil
}

func (s *Service) Delivery(ctx context.Context, actor Actor, orderID string) (Delivery, error) {
	if actor.ID <= 0 || !idValid(orderID) {
		return Delivery{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return Delivery{}, err
	}
	order, ok := st.Orders[orderID]
	if !ok {
		return Delivery{}, ErrNotFound
	}
	if order.BuyerID != actor.ID {
		return Delivery{}, ErrForbidden
	}
	return s.delivery(order)
}

func (s *Service) ListOrders(ctx context.Context, actor Actor, after string, limit int) (OrderPage, error) {
	if actor.ID <= 0 || !pageValid(after, limit) {
		return OrderPage{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return OrderPage{}, err
	}
	ids := make([]string, 0)
	for id, order := range st.Orders {
		if id > after && order.BuyerID == actor.ID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	result := OrderPage{Items: []Order{}}
	for _, id := range ids {
		if len(result.Items) == limit {
			result.Next = result.Items[len(result.Items)-1].ID
			break
		}
		result.Items = append(result.Items, st.Orders[id].Order)
	}
	return result, nil
}

func (s *Service) OrderByKey(ctx context.Context, actor Actor, kind, requestKey string) (Delivery, error) {
	if actor.ID <= 0 || !keyValid(requestKey) || (kind != "order" && kind != "redeem") {
		return Delivery{}, ErrInvalid
	}
	return s.Delivery(ctx, actor, s.hash(kind, actor.ID, requestKey))
}
