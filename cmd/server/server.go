//nolint:wrapcheck // No need to wrap errors here.
package main

import (
	"cmp"
	"crypto"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/render"
	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/handler"
	"github.com/murar8/local-jwks-server/internal/token"
)

// createPrivateKey generates a random key if the default key file is missing.
func createPrivateKey(cfg *config.JWK) (crypto.Signer, error) {
	path := cmp.Or(cfg.KeyFile, config.DefaultKeyFile)
	keyFile, err := os.ReadFile(path)
	if cfg.KeyFile == "" && errors.Is(err, fs.ErrNotExist) {
		log.Printf("%s not found, generating a random key", path)
		return token.GeneratePrivateKey(cfg.Alg, cfg.RsaKeySize)
	}

	if err != nil {
		return nil, err
	}

	log.Printf("using key from %s", path)

	return token.ParsePrivateKey(keyFile, cfg.Alg)
}

// maxBodySize exceeds any JWT payload usable in an HTTP header.
const maxBodySize = 1 << 20

func createRouter() *chi.Mux {
	router := chi.NewRouter()

	router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		handler.RenderError(w, r, http.StatusNotFound, "not found")
	})
	router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		handler.RenderError(w, r, http.StatusMethodNotAllowed, "method not allowed")
	})

	router.Use(middleware.AllowContentType("application/json"))
	router.Use(middleware.RequestSize(maxBodySize))
	router.Use(middleware.Heartbeat("/health"))
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger)
	router.Use(middleware.Recoverer)
	router.Use(render.SetContentType(render.ContentTypeJSON))

	return router
}

func main() {
	if err := token.AllowLegacyRSAKeys(); err != nil {
		log.Fatalf("failed to configure key policy: %s", err)
	}

	cfg, err := config.New()
	if err != nil {
		log.Fatalf("failed to initialize config: %s", err)
	}

	privateKey, err := createPrivateKey(&cfg.JWK)
	if err != nil {
		log.Fatalf("failed to initialize private key: %s", err)
	}

	tokenService, err := token.FromRawKey(privateKey, &cfg.JWK)
	if err != nil {
		log.Fatalf("failed to initialize token service: %s", err)
	}

	router := createRouter()
	handlers := handler.New(tokenService)
	router.Get("/.well-known/jwks.json", handlers.HandleJWKS)
	router.Post("/jwt/sign", handlers.HandleSign)

	addr := (&net.TCPAddr{IP: cfg.Server.Addr, Port: int(cfg.Server.Port)}).String()
	log.Printf("listening on %s", addr)

	server := &http.Server{
		Addr:         addr,
		Handler:      router,
		ReadTimeout:  cfg.Server.HTTPReqTimeout,
		WriteTimeout: cfg.Server.HTTPReqTimeout,
	}

	if err = server.ListenAndServe(); err != nil {
		log.Fatalf("failed to start server: %s", err)
	}
}
