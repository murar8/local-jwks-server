//nolint:wrapcheck // No need to wrap errors here.
package main

import (
	"cmp"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"

	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/httpapi"
	"github.com/murar8/local-jwks-server/internal/keys"
	"github.com/murar8/local-jwks-server/internal/signer"
)

// defaultKeyFile is read when JWK_KEY_FILE is unset.
const defaultKeyFile = "/etc/local-jwks-server/key.pem"

// newLogger returns a text logger writing to stderr.
func newLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

// loadPrivateKey reads the configured key file, generating a random key if the default key file is missing.
func loadPrivateKey(logger *slog.Logger, cfg *config.JWK) (crypto.Signer, error) {
	path := cmp.Or(cfg.KeyFile, defaultKeyFile)

	keyFile, err := os.ReadFile(path)
	if cfg.KeyFile == "" && errors.Is(err, fs.ErrNotExist) {
		return generatePrivateKey(logger, cfg, path)
	}

	if err != nil {
		return nil, err
	}

	key, err := keys.Parse(keyFile, cfg.Alg)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", path, err)
	}

	logger.Info("loaded key from file", slog.String("path", path), slog.String("alg", cfg.Alg.String()))

	return key, nil
}

// generatePrivateKey generates a random key in place of the missing default key file at path.
func generatePrivateKey(logger *slog.Logger, cfg *config.JWK, path string) (crypto.Signer, error) {
	key, err := keys.Generate(cfg.Alg, keys.GenerateOptions{RSAKeySize: cfg.RSAKeySize})
	if err != nil {
		return nil, fmt.Errorf("failed to generate %s key: %w", cfg.Alg, err)
	}

	logger.Info("key file not found, generated a random key",
		slog.String("path", path), slog.String("alg", cfg.Alg.String()))

	return key, nil
}

func run(logger *slog.Logger, cfg *config.Config) error {
	privateKey, err := loadPrivateKey(logger, &cfg.JWK)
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

	addr := cfg.Server.HostPort()

	var lc net.ListenConfig

	// Bind before logging, so "listening" is only reported once the port is actually open.
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}

	// The configured address, rather than ln.Addr(): a 0.0.0.0 listener reports itself as [::].
	logger.Info("listening", slog.String("addr", addr))

	server := &http.Server{
		Handler:      httpapi.New(s, logger),
		ReadTimeout:  cfg.Server.HTTPReqTimeout,
		WriteTimeout: cfg.Server.HTTPReqTimeout,
		// Route net/http's internal errors (e.g. retried accept errors) through slog.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	return server.Serve(ln)
}

func main() {
	cfg, err := config.New()
	if err != nil {
		// The configured level is unknown at this point, fall back to the default.
		newLogger(slog.LevelInfo).Error("failed to load config", slog.Any("error", err))
		os.Exit(1)
	}

	logger := newLogger(cfg.Log.Level)
	// Also route slog.Default and the log package (e.g. from dependencies) through the configured logger.
	slog.SetDefault(logger)
	// log package output is usually a warning, keep it visible at LOG_LEVEL=warn.
	slog.SetLogLoggerLevel(slog.LevelWarn)

	if err = run(logger, cfg); err != nil {
		logger.Error("failed to run server", slog.Any("error", err))
		os.Exit(1)
	}
}
