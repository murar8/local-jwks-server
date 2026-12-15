package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"

	"github.com/murar8/local-jwks-server/internal/httpapi"
)

// fakeSigner returns canned results and records the token it was asked to sign.
type fakeSigner struct {
	keySet jwk.Set
	signed []byte
	err    error
	got    jwt.Token
}

func (f *fakeSigner) KeySet() jwk.Set {
	return f.keySet
}

func (f *fakeSigner) Sign(t jwt.Token) ([]byte, error) {
	f.got = t

	return f.signed, f.err
}

func TestRouter(t *testing.T) {
	t.Parallel()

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
			httpapi.New(&fakeSigner{}).ServeHTTP(w, httptest.NewRequest(tt.method, tt.path, nil))

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
			assert.JSONEq(t, tt.wantBody, w.Body.String())
		})
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	httpapi.New(&fakeSigner{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, ".", w.Body.String())
}

// panicSigner panics when the key set is requested to exercise the recovery middleware.
type panicSigner struct{ fakeSigner }

func (panicSigner) KeySet() jwk.Set { panic("boom") }

func TestRecoversFromPanics(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	httpapi.New(&panicSigner{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}
