// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"github.com/LIghtJUNction/gitstore"
)

func TestExplicitInitializationIsPrivateAndRefusesOverwrite(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "inventory.git")
	key := filepath.Join(root, "fulfillment.agekey")
	if err := initialize([]string{"--repo", repo, "--identity-file", key}); err != nil {
		t.Fatal(err)
	}
	contents, err := privateFile(key, 16<<10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gitstore.Open(context.Background(), gitstore.Config{Path: repo, Identity: contents}, gitstore.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := initialize([]string{"--repo", repo, "--identity-file", key}); err == nil {
		t.Fatal("init overwrote an existing store")
	}
	preserved, err := os.ReadFile(key)
	if err != nil || strings.TrimSpace(string(preserved)) != contents {
		t.Fatal("refused initialization changed custody key")
	}
}

func TestProfileAuthenticationRechecksTheCurrentAccount(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() || r.Header.Get("Authorization") != "Bearer synthetic-session-0000000000000000000000" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"success":true,"data":{"id":42,"age_public_key":%q}}`, identity.Recipient().String())
	}))
	defer endpoint.Close()
	auth := profileAuthenticator(endpoint.URL)
	request := httptest.NewRequest("POST", "/orders", nil)
	request.Header.Set("Authorization", "Bearer synthetic-session-0000000000000000000000")
	request.Header.Set("X-User-ID", "1234")
	request.Header.Set("X-Age-Recipient", "attacker")
	actor, err := auth(context.Background(), request)
	if err != nil || actor.ID != 42 || actor.Recipient != identity.Recipient().String() {
		t.Fatalf("profile binding: %+v %v", actor, err)
	}
	revoked.Store(true)
	if _, err := auth(context.Background(), request); !errors.Is(err, gitstore.ErrUnauthorized) {
		t.Fatalf("revoked session reused: %v", err)
	}
}

func TestPrivateFilesRejectLinksPermissionsAndRepositoryPlacement(t *testing.T) {
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if err := os.WriteFile(key, []byte("synthetic-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0400, 0600, 0700, 0644, 0000} {
		if err := os.Chmod(key, mode); err != nil {
			t.Fatal(err)
		}
		_, err := privateFile(key, 4096)
		if valid := mode == 0400 || mode == 0600; valid != (err == nil) {
			t.Fatalf("unexpected private-file result for mode %04o: %v", mode, err)
		}
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "key-link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(link, 4096); err == nil {
		t.Fatal("private key symlink accepted")
	}
	repo := filepath.Join(root, "repo.git")
	if err := os.Mkdir(repo, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "repo-alias")
	if err := os.Symlink(repo, alias); err != nil {
		t.Fatal(err)
	}
	if err := outsideRepository(repo, filepath.Join(alias, "key")); err == nil {
		t.Fatal("repository alias bypassed private-file separation")
	}
	if err := outsideRepository(repo, key); err != nil {
		t.Fatal(err)
	}
	if err := serve([]string{"--repo", repo, "--identity-file", filepath.Join(repo, "key"), "--profile-url", "http://127.0.0.1/profile"}); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("serve did not reject a private file inside the repository: %v", err)
	}
}

func TestInitializationIgnoresGitEnvironmentAndTemplates(t *testing.T) {
	root := t.TempDir()
	template := filepath.Join(root, "template")
	if err := os.Mkdir(template, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(template, "injected"), []byte("template-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_DIR", filepath.Join(root, "wrong-repository.git"))
	t.Setenv("GIT_WORK_TREE", filepath.Join(root, "wrong-worktree"))
	t.Setenv("GIT_TEMPLATE_DIR", template)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.sharedRepository")
	t.Setenv("GIT_CONFIG_VALUE_0", "all")
	repo, key := filepath.Join(root, "correct.git"), filepath.Join(root, "key")
	if err := initialize([]string{"--repo", repo, "--identity-file", key}); err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{filepath.Join(repo, "injected"), filepath.Join(root, "wrong-repository.git"), filepath.Join(root, "wrong-worktree")} {
		if _, err := os.Lstat(unwanted); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Git environment affected initialization: %s", unwanted)
		}
	}
	identity, err := privateFile(key, 16<<10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gitstore.Open(context.Background(), gitstore.Config{Path: repo, Identity: identity}, gitstore.Options{}); err != nil {
		t.Fatalf("sanitized initialized store did not open: %v", err)
	}
}
