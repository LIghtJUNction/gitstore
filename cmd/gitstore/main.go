// Copyright (C) 2026 LIghtJUNction. SPDX-License-Identifier: AGPL-3.0-or-later.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/LIghtJUNction/gitstore"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: gitstore init|serve|version")
	}
	switch args[0] {
	case "version":
		fmt.Println(version)
		return nil
	case "init":
		return initialize(args[1:])
	case "serve":
		return serve(args[1:])
	default:
		return errors.New("usage: gitstore init|serve|version")
	}
}
func initialize(args []string) error {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	repo := flags.String("repo", "", "absolute path of a new private bare Git repository")
	key := flags.String("identity-file", "", "absolute path of a new platform age identity file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*repo) || !filepath.IsAbs(*key) || filepath.Clean(*repo) != *repo || filepath.Clean(*key) != *key {
		return errors.New("init requires absolute --repo and --identity-file paths")
	}
	if err := outsideRepository(*repo, *key); err != nil {
		return err
	}
	if _, err := os.Lstat(*repo); !errors.Is(err, os.ErrNotExist) {
		return errors.New("repository path already exists or is inaccessible")
	}
	if _, err := os.Lstat(*key); !errors.Is(err, os.ErrNotExist) {
		return errors.New("identity file already exists or is inaccessible")
	}
	binary, err := exec.LookPath("git")
	if err != nil {
		return errors.New("git is required")
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return errors.New("could not create age identity")
	}
	file, err := os.OpenFile(*key, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("could not create private identity file")
	}
	if _, err = file.WriteString(identity.String() + "\n"); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.New("could not persist identity file")
	}
	if err := os.Mkdir(*repo, 0700); err != nil {
		return errors.New("could not create repository directory; identity remains in the requested file")
	}
	command := exec.Command(binary, "-c", "core.hooksPath="+os.DevNull, "-c", "init.templateDir=", "init", "--bare", "--initial-branch=main", "--template=", *repo)
	command.Dir = *repo
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "GIT_") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0")
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Run(); err != nil {
		return errors.New("Git initialization failed; inspect the explicitly requested repository and identity file")
	}
	fmt.Println("Initialized private GitStore repository and platform age identity.")
	return nil
}

func outsideRepository(repo, privatePath string) error {
	if !filepath.IsAbs(repo) || !filepath.IsAbs(privatePath) || filepath.Clean(repo) != repo || filepath.Clean(privatePath) != privatePath {
		return errors.New("repository and private file paths must be absolute and clean")
	}
	canonicalRepo, err := filepath.EvalSymlinks(repo)
	if errors.Is(err, os.ErrNotExist) {
		parent, parentErr := filepath.EvalSymlinks(filepath.Dir(repo))
		if parentErr != nil {
			return errors.New("repository parent is inaccessible")
		}
		canonicalRepo, err = filepath.Join(parent, filepath.Base(repo)), nil
	}
	if err != nil {
		return errors.New("repository path is inaccessible")
	}
	privateParent, err := filepath.EvalSymlinks(filepath.Dir(privatePath))
	if err != nil {
		return errors.New("private file parent is inaccessible")
	}
	relative, err := filepath.Rel(canonicalRepo, filepath.Join(privateParent, filepath.Base(privatePath)))
	if err != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("private files must be outside the data repository")
	}
	return nil
}

func privateFile(path string, limit int64) (string, error) {
	valid := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && (info.Mode() == 0400 || info.Mode() == 0600) && info.Size() >= 1 && info.Size() <= limit
	}
	info, err := os.Lstat(path)
	if err != nil || !valid(info) {
		return "", errors.New("private file must be a regular 0400 or 0600 file within the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("could not open private file")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !valid(opened) || !os.SameFile(info, opened) {
		return "", errors.New("private file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return "", errors.New("could not read private file")
	}
	return strings.TrimSpace(string(data)), nil
}
func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	repo := flags.String("repo", "", "absolute private bare Git repository")
	key := flags.String("identity-file", "", "private platform age identity file")
	listen := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
	profileURL := flags.String("profile-url", "", "trusted current-user profile endpoint")
	paymentURL := flags.String("payment-url", "", "trusted financial host API base URL")
	paymentKey := flags.String("payment-token-file", "", "private service token for the financial host")
	maxFile := flags.Int64("max-file-bytes", gitstore.DefaultMaxFileBytes, "maximum plaintext file bytes")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !gitstore.TrustedHTTPURL(*profileURL) {
		return errors.New("serve requires an HTTPS or loopback HTTP --profile-url")
	}
	if err := outsideRepository(*repo, *key); err != nil {
		return err
	}
	identity, err := privateFile(*key, 16<<10)
	if err != nil {
		return err
	}
	options := gitstore.Options{}
	if *paymentURL != "" || *paymentKey != "" {
		if err := outsideRepository(*repo, *paymentKey); err != nil {
			return err
		}
		token, err := privateFile(*paymentKey, 4096)
		if err != nil {
			return err
		}
		payments, err := gitstore.NewHTTPPayments(*paymentURL, token)
		if err != nil {
			return err
		}
		options.Payments = payments
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	service, err := gitstore.Open(ctx, gitstore.Config{Path: *repo, Identity: identity, MaxFileBytes: *maxFile}, options)
	if err != nil {
		return err
	}
	handler := gitstore.NewHandler(service, profileAuthenticator(*profileURL))
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
				_ = service.Recover(bounded, 20)
				cancel()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		bounded, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(bounded)
	}()
	fmt.Println("GitStore listening on " + *listen)
	err = server.ListenAndServe()
	stop()
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func profileAuthenticator(endpoint string) gitstore.Authenticate {
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, request *http.Request) (gitstore.Actor, error) {
		values := request.Header.Values("Authorization")
		if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || len(values[0]) < 40 || len(values[0]) > 4096 {
			return gitstore.Actor{}, gitstore.ErrUnauthorized
		}
		upstream, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return gitstore.Actor{}, gitstore.ErrUnavailable
		}
		upstream.Header.Set("Authorization", values[0])
		response, err := client.Do(upstream)
		if err != nil {
			return gitstore.Actor{}, gitstore.ErrUnavailable
		}
		defer response.Body.Close()
		if response.StatusCode == 401 {
			return gitstore.Actor{}, gitstore.ErrUnauthorized
		}
		if response.StatusCode == 403 {
			return gitstore.Actor{}, gitstore.ErrForbidden
		}
		if response.StatusCode != 200 {
			return gitstore.Actor{}, gitstore.ErrUnavailable
		}
		var profile struct {
			Success bool `json:"success"`
			Data    struct {
				ID        int64  `json:"id"`
				Recipient string `json:"age_public_key"`
			} `json:"data"`
		}
		if json.NewDecoder(io.LimitReader(response.Body, 128<<10)).Decode(&profile) != nil || !profile.Success || profile.Data.ID <= 0 || profile.Data.Recipient == "" {
			return gitstore.Actor{}, gitstore.ErrUnavailable
		}
		return gitstore.Actor{ID: profile.Data.ID, Recipient: profile.Data.Recipient, Credential: strings.TrimPrefix(values[0], "Bearer ")}, nil
	}
}
