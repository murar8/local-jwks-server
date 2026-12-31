package main

import (
	"cmp"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/httpapi"
	"github.com/murar8/local-jwks-server/internal/keys"
	"github.com/murar8/local-jwks-server/internal/signer"
)

// defaultKeyFile is read when JWK_KEY_FILE is unset.
const defaultKeyFile = "/etc/local-jwks-server/key.pem"

// loadPrivateKey reads the configured key file, generating a random key if the default key file is missing.
//
//nolint:wrapcheck // os errors include the path and keys.Generate has no file; the caller adds context.
func loadPrivateKey(cfg *config.JWK) (crypto.Signer, error) {
	path := cmp.Or(cfg.KeyFile, defaultKeyFile)

	keyFile, err := os.ReadFile(path)
	if cfg.KeyFile == "" && errors.Is(err, fs.ErrNotExist) {
		log.Printf("%s not found, generating a random key", path)
		return keys.Generate(cfg.Alg, keys.GenerateOptions{RSAKeySize: cfg.RSAKeySize})
	}

	if err != nil {
		return nil, err
	}

	key, err := keys.Parse(keyFile, cfg.Alg)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", path, err)
	}

	log.Printf("using key from %s", path)

	return key, nil
}

func run(ctx context.Context) error {
	cfg, err := config.New(os.Environ())
	if err != nil {
		return fmt.Errorf("failed to initialize config: %w", err)
	}

	privateKey, err := loadPrivateKey(&cfg.JWK)
	if err != nil {
		return fmt.Errorf("failed to initialize private key: %w", err)
	}

	s, err := signer.New(privateKey, signer.Options{
		Alg:             cfg.JWK.Alg,
		KeyOps:          cfg.JWK.KeyOps,
		FlattenAudience: cfg.JWK.FlattenAudience,
	})
	if err != nil {
		return fmt.Errorf("failed to initialize signer: %w", err)
	}

	logFormatter := middleware.DefaultLogFormatter{
		Logger:  log.New(os.Stdout, "", log.LstdFlags),
		NoColor: cfg.Log.ColorDisabled(),
	}
	server := &http.Server{
		Handler:      httpapi.New(s, &logFormatter),
		ReadTimeout:  cfg.Server.HTTPReqTimeout,
		WriteTimeout: cfg.Server.HTTPReqTimeout,
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	listenConfig := net.ListenConfig{}
	addr := cfg.Server.HostPort()

	listener, err := listenConfig.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	log.Printf("listening on %s", listener.Addr())

	serverErrChan := make(chan error, 1)
	go func() {
		serverErrChan <- server.Serve(listener)
	}()

	select {
	case serverErr := <-serverErrChan:
		return fmt.Errorf("failed to serve: %w", serverErr)
	case <-ctx.Done():
	}

	log.Printf("shutting down: %v", context.Cause(ctx))
	stop()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.Server.ShutdownTimeout)
	defer cancel()

	err = server.Shutdown(ctx)
	if err != nil {
		return fmt.Errorf("failed to shut down server: %w", err)
	}

	log.Print("server stopped")

	return nil
}

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}
