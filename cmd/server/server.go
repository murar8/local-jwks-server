//nolint:wrapcheck // No need to wrap errors here.
package main

import (
	"cmp"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"

	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/handler"
	"github.com/murar8/local-jwks-server/internal/token"
)

// newTokenService generates a random key if the default key file is missing.
func newTokenService(cfg *config.JWK) (*token.Service, error) {
	opts := token.Options{Alg: cfg.Alg, KeyOps: cfg.KeyOps, FlattenAudience: cfg.FlattenAudience}
	path := cmp.Or(cfg.KeyFile, config.DefaultKeyFile)

	keyFile, err := os.ReadFile(path)
	if cfg.KeyFile == "" && errors.Is(err, fs.ErrNotExist) {
		log.Printf("%s not found, generating a random key", path)
		return token.FromRandomKey(opts, token.KeyGenOptions{RSABits: cfg.RSAKeySize})
	}

	if err != nil {
		return nil, err
	}

	log.Printf("using key from %s", path)

	return token.FromPEM(opts, keyFile)
}

func main() {
	cfg, err := config.New()
	if err != nil {
		log.Fatalf("failed to initialize config: %s", err)
	}

	tokenService, err := newTokenService(&cfg.JWK)
	if err != nil {
		log.Fatalf("failed to initialize token service: %s", err)
	}

	addr := cfg.Server.HostPort()
	log.Printf("listening on %s", addr)

	server := &http.Server{
		Addr:         addr,
		Handler:      handler.NewRouter(tokenService),
		ReadTimeout:  cfg.Server.HTTPReqTimeout,
		WriteTimeout: cfg.Server.HTTPReqTimeout,
	}

	if err = server.ListenAndServe(); err != nil {
		log.Fatalf("failed to start server: %s", err)
	}
}
