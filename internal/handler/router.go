package handler

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// maxBodySize exceeds any JWT payload usable in an HTTP header.
const maxBodySize = 1 << 20

// NewRouter serves the JWKS and signing endpoints, plus a /health heartbeat.
func NewRouter(tokenService TokenService) http.Handler {
	router := chi.NewRouter()

	router.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	router.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	})

	router.Use(middleware.RequestSize(maxBodySize))
	router.Use(middleware.Heartbeat("/health"))
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger)
	router.Use(middleware.Recoverer)

	h := &handlers{tokenService}
	router.Get("/.well-known/jwks.json", h.handleJWKS)
	router.Post("/jwt/sign", h.handleSign)

	return router
}
