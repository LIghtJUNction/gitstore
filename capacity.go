// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"encoding/json"
	"strings"
)

const maxPlanBytes = 16 * (maxItemBytes*6 + 1024)
const maxStockPayloadBytes = maxItemBytes*6 + 4096

// deliveryCapacity bounds the eventual order and its file metadata before a
// financial authorization. It measures escaped JSON one part at a time without
// creating or exposing a delivery. Twice the plaintext covers age armor and
// JSON quoting; 128 KiB also covers recipient headers, checkout and receipts.
func (s *Service) deliveryCapacity(st *state, order storedOrder) (int, error) {
	plan, err := s.open(order.Plan, maxPlanBytes)
	if err != nil {
		return 0, err
	}
	var steps []Step
	if json.Unmarshal(plan, &steps) != nil || len(steps) < 1 || len(steps) > 16 {
		return 0, ErrUnavailable
	}
	header, _ := json.Marshal(deliveryPayload{OrderID: order.ID, BuyerID: order.BuyerID, ProductID: order.ProductID, Recipient: order.Recipient, Parts: []DeliveryPart{}})
	orderJSON, _ := json.Marshal(order)
	budget := len(orderJSON) + 2*len(header) + (128 << 10)
	files := map[string]bool{}
	stockPosition := 0
	for quantity := 0; quantity < order.Quantity; quantity++ {
		for _, step := range steps {
			part := DeliveryPart{Type: step.Type}
			switch step.Type {
			case "text":
				part.Text = step.Text
			case "unique_stock":
				if stockPosition >= len(order.StockIDs) {
					return 0, ErrUnavailable
				}
				id := order.StockIDs[stockPosition]
				stockPosition++
				item, ok := st.Stock[id]
				if !ok || item.OrderID != order.ID || item.ProductID != order.ProductID {
					return 0, ErrConflict
				}
				raw, err := s.open(item.Ciphertext, maxStockPayloadBytes)
				if err != nil {
					return 0, err
				}
				var payload stockPayload
				if json.Unmarshal(raw, &payload) != nil || payload.ID != id || payload.ProductID != order.ProductID {
					return 0, ErrUnavailable
				}
				part.Text = payload.Text
			case "file":
				original, ok := st.Files[step.FileID]
				if !ok || original.OwnerID != order.SellerID || original.OrderID != "" {
					return 0, ErrUnavailable
				}
				file := original.File
				file.ID = s.hash("delivered-file", order.ID, original.ID)
				part.File = &file
				if !files[file.ID] {
					files[file.ID] = true
					stored, _ := json.Marshal(storedFile{File: file, OwnerID: order.BuyerID, OrderID: order.ID, Blob: strings.Repeat("f", 64)})
					budget += len(stored) + len(file.ID) + 4
				}
			default:
				return 0, ErrUnavailable
			}
			raw, _ := json.Marshal(part)
			budget += 2 * (len(raw) + 1)
			if budget > maxStateBytes {
				return 0, ErrCapacity
			}
		}
	}
	if stockPosition != len(order.StockIDs) {
		return 0, ErrUnavailable
	}
	return budget, nil
}

// Pending orders own a durable ceiling for their final metadata footprint.
// Every Git mutation includes unused ceilings in its capacity check, so new
// catalog or inventory writes cannot take space already promised to a payment.
func checkStateCapacity(st *state, actual int) error {
	usedFiles := map[string]int{}
	for _, file := range st.Files {
		if file.OrderID != "" {
			raw, _ := json.Marshal(file)
			usedFiles[file.OrderID] += len(raw) + len(file.ID) + 4
		}
	}
	projected := actual
	for _, order := range st.Orders {
		if order.State != PendingPayment && order.State != PendingSettlement {
			continue
		}
		raw, _ := json.Marshal(order)
		used := len(raw) + usedFiles[order.ID]
		if order.CapacityBytes <= 0 || used > order.CapacityBytes {
			return ErrCapacity
		}
		projected += order.CapacityBytes - used
		if projected > maxStateBytes {
			return ErrCapacity
		}
	}
	if projected > maxStateBytes {
		return ErrCapacity
	}
	return nil
}
