// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package gitstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
)

const stateRef = "refs/heads/main"

type Service struct {
	path          string
	gitBinary     string
	identity      age.Identity
	recipient     age.Recipient
	recipientText string
	hashKey       [32]byte
	maxFileBytes  int64
	payments      PaymentAuthorizer
	recoveryMu    sync.Mutex
	recoveryAfter string
}

// Open never initializes a repository or generates replacement keys. Install
// an empty private bare repository explicitly with umask 077; git init --bare.
// All instances that serve this store must use this same canonical repository.
func Open(ctx context.Context, config Config, options Options) (*Service, error) {
	path, identityText := config.Path, config.Identity
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInvalid
	}
	if config.MaxFileBytes == 0 {
		config.MaxFileBytes = DefaultMaxFileBytes
	}
	if config.MaxFileBytes < 1 || config.MaxFileBytes > MaxFileBytesLimit {
		return nil, ErrInvalid
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	identity, recipient, secret, err := parseIdentity(identityText)
	if err != nil {
		return nil, err
	}
	binary, err := exec.LookPath("git")
	if err != nil {
		return nil, ErrUnavailable
	}
	s := &Service{path: path, gitBinary: binary, identity: identity, recipient: recipient, recipientText: recipientString(recipient), maxFileBytes: config.MaxFileBytes, payments: options.Payments}
	s.hashKey = sha256.Sum256([]byte("lmm-gitstore-idempotency-v1\x00" + secret))
	output, err := s.git(ctx, nil, "rev-parse", "--is-bare-repository")
	if err != nil || string(bytes.TrimSpace(output)) != "true" {
		return nil, ErrInvalid
	}
	if _, _, err := s.read(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// cappedBuffer bounds Git output before decoding it. stderr is never returned
// to clients or logs because Git diagnostic text may contain private paths.
type cappedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *cappedBuffer) Bytes() []byte { return b.buffer.Bytes() }

func (b *cappedBuffer) Write(data []byte) (int, error) {
	if len(data) > b.limit-b.buffer.Len() {
		return 0, ErrCapacity
	}
	return b.buffer.Write(data)
}

func (s *Service) git(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	argv := []string{"--git-dir=" + s.path, "-c", "core.hooksPath=" + os.DevNull, "-c", "gc.auto=0", "-c", "core.fsync=committed"}
	cmd := exec.CommandContext(bounded, s.gitBinary, append(argv, args...)...)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "GIT_") {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_AUTHOR_NAME=LMM GitStore", "GIT_AUTHOR_EMAIL=gitstore@localhost", "GIT_COMMITTER_NAME=LMM GitStore", "GIT_COMMITTER_EMAIL=gitstore@localhost")
	cmd.Stdin = bytes.NewReader(input)
	output := &cappedBuffer{limit: max(maxStateBytes+1024, int(s.maxFileBytes)*2+(128<<10))}
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	err := cmd.Run()
	return output.Bytes(), err
}

func oidValid(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Service) head(ctx context.Context) (string, error) {
	output, err := s.git(ctx, nil, "rev-parse", "--verify", "--quiet", stateRef)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 && len(output) == 0 {
			return "", nil
		}
		return "", ErrUnavailable
	}
	head := strings.TrimSpace(string(output))
	if !oidValid(head) {
		return "", ErrUnavailable
	}
	return head, nil
}

func (s *Service) read(ctx context.Context) (*state, string, error) {
	head, err := s.head(ctx)
	if err != nil {
		return nil, "", err
	}
	if head == "" {
		return newState(s.recipientText), "", nil
	}
	output, err := s.git(ctx, nil, "cat-file", "blob", head+":store.json")
	if err != nil || len(output) > maxStateBytes {
		return nil, "", ErrUnavailable
	}
	var st state
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&st) != nil || decoder.Decode(new(any)) != io.EOF || st.Version != 1 || st.Recipient != s.recipientText || st.Products == nil || st.Stock == nil || st.Vouchers == nil || st.Orders == nil || st.Files == nil || st.Commands == nil {
		return nil, "", ErrUnavailable
	}
	return &st, head, nil
}

// mutate publishes a complete state only if the ref still has the parent we
// read. Failed CAS attempts expose no delivery and rerun against current state.
// No in-memory mutex is relied on for correctness across processes.
func (s *Service) mutate(ctx context.Context, fn func(*state) (bool, error)) error {
	for attempt := 0; attempt < 64; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		st, parent, err := s.read(ctx)
		if err != nil {
			return err
		}
		changed, err := fn(st)
		if err != nil || !changed {
			return err
		}
		raw, err := json.Marshal(st)
		if err != nil {
			return ErrUnavailable
		}
		if err := checkStateCapacity(st, len(raw)); err != nil {
			return err
		}
		blob, err := s.git(ctx, raw, "hash-object", "-w", "--stdin")
		if err != nil {
			return ErrUnavailable
		}
		blobID := strings.TrimSpace(string(blob))
		if !oidValid(blobID) {
			return ErrUnavailable
		}
		treeInput := "100644 blob " + blobID + "\tstore.json\n"
		if len(st.Files) > 0 {
			ids := make([]string, 0, len(st.Files))
			for id := range st.Files {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			var files strings.Builder
			for _, id := range ids {
				file := st.Files[id]
				if !idValid(id) || !oidValid(file.Blob) || file.ID != id {
					return ErrUnavailable
				}
				files.WriteString("100644 blob " + file.Blob + "\t" + id + ".age\n")
			}
			fileTree, err := s.git(ctx, []byte(files.String()), "mktree")
			if err != nil {
				return ErrUnavailable
			}
			fileTreeID := strings.TrimSpace(string(fileTree))
			if !oidValid(fileTreeID) {
				return ErrUnavailable
			}
			treeInput += "040000 tree " + fileTreeID + "\tfiles\n"
		}
		tree, err := s.git(ctx, []byte(treeInput), "mktree")
		if err != nil {
			return ErrUnavailable
		}
		treeID := strings.TrimSpace(string(tree))
		if !oidValid(treeID) {
			return ErrUnavailable
		}
		args := []string{"commit-tree", treeID, "-m", "Update GitStore state"}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		commit, err := s.git(ctx, nil, args...)
		if err != nil {
			return ErrUnavailable
		}
		commitID := strings.TrimSpace(string(commit))
		if !oidValid(commitID) {
			return ErrUnavailable
		}
		old := parent
		if old == "" {
			old = strings.Repeat("0", len(commitID))
		}
		if _, err = s.git(ctx, nil, "update-ref", stateRef, commitID, old); err == nil {
			return nil
		}
		// The update may have succeeded just before cancellation/response loss.
		current, readErr := s.head(ctx)
		if readErr != nil {
			return ErrUnavailable
		}
		if current == commitID {
			return nil
		}
		if current == parent {
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		// Another writer advanced the ref. Re-evaluate entitlement and stock.
	}
	return ErrConflict
}
