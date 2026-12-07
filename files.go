// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"context"
	"encoding/json"
	"mime"
	"strings"
	"unicode"
)

type filePayload struct {
	File    File   `json:"file"`
	OwnerID int64  `json:"owner_id"`
	OrderID string `json:"order_id,omitempty"`
	Data    []byte `json:"data"`
}

func filenameValid(name string) bool {
	return textValid(name, 180, false) && name != "." && name != ".." && name == strings.TrimSpace(name) && !strings.ContainsAny(name, "/\\") && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (s *Service) UploadFile(ctx context.Context, actor Actor, in UploadInput) (File, error) {
	if actor.ID <= 0 || !keyValid(in.RequestKey) || !filenameValid(in.Filename) || len(in.Data) == 0 || int64(len(in.Data)) > s.maxFileBytes {
		return File{}, ErrInvalid
	}
	if in.ContentType == "" {
		in.ContentType = "application/octet-stream"
	}
	mediaType, parameters, err := mime.ParseMediaType(in.ContentType)
	if err != nil || len(parameters) != 0 || len(mediaType) > 100 {
		return File{}, ErrInvalid
	}
	in.ContentType = mediaType
	id := s.hash("file", actor.ID, in.RequestKey)
	commandID, hash := s.hash("upload", actor.ID, in.RequestKey), s.hash("upload-input", in.Filename, in.ContentType, in.Data)
	var result File
	err = s.mutate(ctx, func(st *state) (bool, error) {
		if found, err := s.replay(st, commandID, hash, &result); found || err != nil {
			return false, err
		}
		if _, ok := st.Files[id]; ok {
			return false, ErrConflict
		}
		result = File{ID: id, Filename: in.Filename, ContentType: in.ContentType, Size: int64(len(in.Data))}
		raw, _ := json.Marshal(filePayload{File: result, OwnerID: actor.ID, Data: in.Data})
		ciphertext, err := s.seal(raw, nil)
		if err != nil {
			return false, err
		}
		blob, err := s.writeBlob(ctx, ciphertext)
		if err != nil {
			return false, err
		}
		st.Files[id] = storedFile{File: result, OwnerID: actor.ID, Blob: blob}
		return true, s.remember(st, commandID, hash, result)
	})
	return result, err
}

func (s *Service) writeBlob(ctx context.Context, ciphertext string) (string, error) {
	output, err := s.git(ctx, []byte(ciphertext), "hash-object", "-w", "--stdin")
	if err != nil {
		return "", ErrUnavailable
	}
	id := strings.TrimSpace(string(output))
	if !oidValid(id) {
		return "", ErrUnavailable
	}
	return id, nil
}

func (s *Service) readFile(ctx context.Context, file storedFile) ([]byte, error) {
	if !oidValid(file.Blob) || file.Size < 1 || file.Size > s.maxFileBytes {
		return nil, ErrUnavailable
	}
	ciphertext, err := s.git(ctx, nil, "cat-file", "blob", file.Blob)
	if err != nil {
		return nil, ErrUnavailable
	}
	plain, err := s.open(string(ciphertext), int(s.maxFileBytes)*2+(16<<10))
	if err != nil {
		return nil, err
	}
	var payload filePayload
	if json.Unmarshal(plain, &payload) != nil || payload.File != file.File || payload.OwnerID != file.OwnerID || payload.OrderID != file.OrderID || int64(len(payload.Data)) != file.Size {
		return nil, ErrUnavailable
	}
	return payload.Data, nil
}

func (s *Service) Download(ctx context.Context, actor Actor, orderID, fileID string) (Download, error) {
	if actor.ID <= 0 || !idValid(orderID) || !idValid(fileID) {
		return Download{}, ErrInvalid
	}
	st, _, err := s.read(ctx)
	if err != nil {
		return Download{}, err
	}
	order, ok := st.Orders[orderID]
	if !ok {
		return Download{}, ErrNotFound
	}
	if order.BuyerID != actor.ID {
		return Download{}, ErrForbidden
	}
	if order.State != Fulfilled && order.State != PendingSettlement {
		return Download{}, ErrConflict
	}
	file, ok := st.Files[fileID]
	if !ok || file.OrderID != orderID || file.OwnerID != actor.ID {
		return Download{}, ErrNotFound
	}
	// Both the order's authenticated encrypted envelope and the file envelope
	// must name the same file. A guessed ID is not a download capability.
	delivery, err := s.delivery(order)
	if err != nil {
		return Download{}, err
	}
	found := false
	for _, part := range delivery.Parts {
		if part.File != nil && *part.File == file.File {
			found = true
			break
		}
	}
	if !found {
		return Download{}, ErrNotFound
	}
	data, err := s.readFile(ctx, file)
	if err != nil {
		return Download{}, err
	}
	return Download{File: file.File, Data: data}, nil
}
