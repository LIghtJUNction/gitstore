// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func parseIdentity(text string) (age.Identity, age.Recipient, string, error) {
	if len(text) > 16<<10 {
		return nil, nil, "", ErrInvalid
	}
	identities, err := age.ParseIdentities(strings.NewReader(text))
	if err != nil || len(identities) != 1 {
		return nil, nil, "", ErrInvalid
	}
	switch identity := identities[0].(type) {
	case *age.X25519Identity:
		return identity, identity.Recipient(), identity.String(), nil
	case *age.HybridIdentity:
		return identity, identity.Recipient(), identity.String(), nil
	default:
		return nil, nil, "", ErrInvalid
	}
}

func parseRecipient(text string) (age.Recipient, error) {
	if !textValid(text, 4096, false) || strings.TrimSpace(text) != text || strings.ContainsAny(text, "\r\n") {
		return nil, ErrInvalid
	}
	// Core can issue existing X25519 keys as well as native post-quantum keys.
	recipients, err := age.ParseRecipients(strings.NewReader(text))
	if err != nil || len(recipients) != 1 {
		return nil, ErrInvalid
	}
	return recipients[0], nil
}

func recipientString(recipient age.Recipient) string {
	if value, ok := recipient.(interface{ String() string }); ok {
		return value.String()
	}
	return ""
}

func (s *Service) seal(plain []byte, extra age.Recipient) (string, error) {
	var output bytes.Buffer
	armored := armor.NewWriter(&output)
	recipients := []age.Recipient{s.recipient}
	if extra != nil && recipientString(extra) != s.recipientText {
		recipients = append(recipients, extra)
	}
	writer, err := age.Encrypt(armored, recipients...)
	if err != nil {
		return "", ErrUnavailable
	}
	if _, err = writer.Write(plain); err != nil {
		return "", ErrUnavailable
	}
	if err = writer.Close(); err != nil {
		return "", ErrUnavailable
	}
	if err = armored.Close(); err != nil {
		return "", ErrUnavailable
	}
	return output.String(), nil
}

func (s *Service) open(ciphertext string, limit int) ([]byte, error) {
	if len(ciphertext) > limit*2+(32<<10) {
		return nil, ErrUnavailable
	}
	reader, err := age.Decrypt(armor.NewReader(strings.NewReader(ciphertext)), s.identity)
	if err != nil {
		return nil, ErrUnavailable
	}
	plain, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil || len(plain) > limit {
		return nil, ErrUnavailable
	}
	return plain, nil
}

func (s *Service) hash(parts ...any) string {
	raw, _ := json.Marshal(parts)
	mac := hmac.New(sha256.New, s.hashKey[:])
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func newVoucher() (string, string, error) {
	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", "", ErrUnavailable
	}
	code := "gs1_" + base64.RawURLEncoding.EncodeToString(entropy[:])
	return code, voucherID(code), nil
}

func voucherID(code string) string {
	if !strings.HasPrefix(code, "gs1_") {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, "gs1_"))
	if err != nil || len(raw) != 32 || "gs1_"+base64.RawURLEncoding.EncodeToString(raw) != code {
		return ""
	}
	digest := sha256.Sum256([]byte(code))
	return hex.EncodeToString(digest[:])
}

func (s *Service) replay(st *state, id, hash string, result any) (bool, error) {
	prior, ok := st.Commands[id]
	if !ok {
		return false, nil
	}
	if prior.Hash != hash {
		return true, ErrConflict
	}
	plain, err := s.open(prior.Result, 1<<20)
	if err != nil || json.Unmarshal(plain, result) != nil {
		return true, ErrUnavailable
	}
	return true, nil
}

func (s *Service) remember(st *state, id, hash string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return ErrUnavailable
	}
	sealed, err := s.seal(raw, nil)
	if err != nil {
		return err
	}
	st.Commands[id] = command{Hash: hash, Result: sealed}
	return nil
}
