package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httplog/v3"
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

// logSchema returns ECS concise with snake_case error keys, matching the rest of the logs.
// Without a ReplaceAttr handler, ECS would log errors as "error" but panics as "error.message".
func logSchema() *httplog.Schema {
	s := *httplog.SchemaECS.Concise(true)
	s.ErrorMessage = httplog.ErrorKey
	s.ErrorStackTrace = "stack_trace"

	return &s
}

// New returns the HTTP handler serving the JWKS and signing endpoints backed by s.
// Every request except the health check is logged to logger.
func New(s Signer, logger *slog.Logger) http.Handler {
	logOptions := &httplog.Options{
		// One readable line per request: method, URL, status and duration go in the message.
		Schema: logSchema(),
		// Defaults to false with non-nil Options.
		RecoverPanics: true,
	}

	router := chi.NewRouter()

	router.NotFound(handleStatus(http.StatusNotFound))
	router.MethodNotAllowed(handleStatus(http.StatusMethodNotAllowed))

	router.Use(middleware.RequestSize(maxBodySize))
	router.Use(middleware.Heartbeat("/health"))
	router.Use(middleware.RequestID)
	router.Use(httplog.RequestLogger(logger, logOptions))
	router.Use(logRequestID)

	router.Get("/.well-known/jwks.json", handleJWKS(s))
	router.Post("/jwt/sign", handleSign(s))

	return router
}

// logRequestID adds the ID assigned by middleware.RequestID to the request log and the response headers,
// so clients can find the log line matching a response.
func logRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := middleware.GetReqID(r.Context())
		w.Header().Set(middleware.RequestIDHeader, id)
		httplog.SetAttrs(r.Context(), slog.String("request_id", id))
		next.ServeHTTP(w, r)
	})
}
