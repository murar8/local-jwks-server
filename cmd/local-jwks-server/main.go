//nolint:wrapcheck // No need to wrap errors here.
package main

import (
	"cmp"
	"crypto"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"

	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/httpapi"
	"github.com/murar8/local-jwks-server/internal/keys"
	"github.com/murar8/local-jwks-server/internal/signer"
)

// defaultKeyFile is read when JWK_KEY_FILE is unset.
const defaultKeyFile = "/etc/local-jwks-server/key.pem"

// loadPrivateKey reads the configured key file, generating a random key if the default key file is missing.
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

	log.Printf("using key from %s", path)

	return keys.Parse(keyFile, cfg.Alg)
}

func main() {
	cfg, err := config.New()
	if err != nil {
		log.Fatalf("failed to initialize config: %s", err)
	}

	privateKey, err := loadPrivateKey(&cfg.JWK)
	if err != nil {
		log.Fatalf("failed to initialize private key: %s", err)
	}

	s, err := signer.New(privateKey, signer.Options{
		Alg:             cfg.JWK.Alg,
		KeyOps:          cfg.JWK.KeyOps,
		FlattenAudience: cfg.JWK.FlattenAudience,
	})
	if err != nil {
		log.Fatalf("failed to initialize signer: %s", err)
	}

	addr := cfg.Server.HostPort()
	log.Printf("listening on %s", addr)

	server := &http.Server{
		Addr:         addr,
		Handler:      httpapi.New(s),
		ReadTimeout:  cfg.Server.HTTPReqTimeout,
		WriteTimeout: cfg.Server.HTTPReqTimeout,
	}

	if err = server.ListenAndServe(); err != nil {
		log.Fatalf("failed to start server: %s", err)
	}
}
