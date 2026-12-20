package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/murar8/local-jwks-server/internal/httpapi/jwks"
	"github.com/murar8/local-jwks-server/internal/httpapi/respond"
	"github.com/murar8/local-jwks-server/internal/httpapi/sign"
)

// maxBodySize exceeds any JWT payload usable in an HTTP header.
const maxBodySize = 1 << 20

// Signer signs tokens and publishes the key set that verifies them.
type Signer interface {
	sign.Signer
	KeySet() jwk.Set
}

// New returns the HTTP handler serving the JWKS and signing endpoints backed by s, logging requests to logger.
func New(s Signer, logger middleware.LoggerInterface) http.Handler {
	router := chi.NewRouter()

	router.NotFound(respond.Status(http.StatusNotFound))
	router.MethodNotAllowed(respond.Status(http.StatusMethodNotAllowed))

	router.Use(middleware.Heartbeat("/health"))
	router.Use(middleware.RequestID)
	router.Use(middleware.RequestLogger(&middleware.DefaultLogFormatter{Logger: logger, NoColor: true}))
	router.Use(middleware.Recoverer)

	router.Get("/.well-known/jwks.json", jwks.Handler(s.KeySet()))
	router.Post("/jwt/sign", sign.Handler(s, logger))

	// Wraps the router so the limit sees the server's own ResponseWriter, not the logger's wrapper,
	// and can close the connection when hit.
	return http.MaxBytesHandler(router, maxBodySize)
}
