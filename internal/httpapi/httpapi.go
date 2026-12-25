package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// maxBodySize exceeds any JWT payload usable in an HTTP header.
const maxBodySize = 1 << 20

// Signer publishes a key set and signs tokens with its private key.
type Signer interface {
	KeySet() jwk.Set
	Sign(t jwt.Token) ([]byte, error)
}

// New returns the HTTP handler serving the JWKS and signing endpoints backed by s, logging requests to logger.
func New(s Signer, logger middleware.LoggerInterface) http.Handler {
	router := chi.NewRouter()

	router.NotFound(handleStatus(http.StatusNotFound))
	router.MethodNotAllowed(handleStatus(http.StatusMethodNotAllowed))

	router.Use(middleware.Heartbeat("/health"))
	router.Use(middleware.RequestID)
	router.Use(middleware.RequestLogger(&middleware.DefaultLogFormatter{Logger: logger}))
	router.Use(middleware.Recoverer)

	router.Get("/.well-known/jwks.json", handleJWKS(s))
	router.Post("/jwt/sign", handleSign(s))

	return http.MaxBytesHandler(router, maxBodySize)
}
