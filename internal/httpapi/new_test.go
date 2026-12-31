package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi"
)

// panicSigner panics when the key set is requested to exercise the recovery middleware.
type panicSigner struct{ fakeSigner }

func (panicSigner) KeySet() jwk.Set { panic("boom") }

func TestNew(t *testing.T) {
	t.Parallel()

	t.Run("responds to health checks", func(t *testing.T) {
		t.Parallel()

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		httpapi.New(&fakeSigner{}, &fakeLogFormatter{}).ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, ".", w.Body.String())
	})

	t.Run("recovers from panics", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
		w := httptest.NewRecorder()
		formatter := &fakeLogFormatter{}
		httpapi.New(&panicSigner{}, formatter).ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		require.Len(t, formatter.entries, 1)
		assert.Equal(t, "boom", formatter.entries[0].panic)
		assert.Equal(t, http.StatusInternalServerError, formatter.entries[0].status)
	})

	t.Run("logs requests with their ID", func(t *testing.T) {
		t.Parallel()

		formatter := &fakeLogFormatter{}
		req := httptest.NewRequest(http.MethodGet, "/unknown", nil)
		req.Header.Set(middleware.RequestIDHeader, "test-id")
		httpapi.New(&fakeSigner{}, formatter).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, formatter.entries, 1)
		assert.Equal(t, "test-id", formatter.entries[0].reqID)
		assert.Equal(t, http.StatusNotFound, formatter.entries[0].status)
	})

	const methodNotAllowedBody = `{"error": "method not allowed", "statusCode": 405}`

	for _, tt := range []struct {
		name, method, path string
		wantStatus         int
		wantBody           string
	}{
		{
			name:       "returns not found status for an unknown path",
			method:     http.MethodGet,
			path:       "/unknown",
			wantStatus: http.StatusNotFound,
			wantBody:   `{"error": "not found", "statusCode": 404}`,
		},
		{
			name:       "returns method not allowed status for GET on the sign endpoint",
			method:     http.MethodGet,
			path:       "/jwt/sign",
			wantStatus: http.StatusMethodNotAllowed,
			wantBody:   methodNotAllowedBody,
		},
		{
			name:       "returns method not allowed status for POST on the JWKS endpoint",
			method:     http.MethodPost,
			path:       "/.well-known/jwks.json",
			wantStatus: http.StatusMethodNotAllowed,
			wantBody:   methodNotAllowedBody,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := httptest.NewRecorder()
			httpapi.New(&fakeSigner{}, &fakeLogFormatter{}).ServeHTTP(w, httptest.NewRequest(tt.method, tt.path, nil))

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
			assert.JSONEq(t, tt.wantBody, w.Body.String())
		})
	}
}
