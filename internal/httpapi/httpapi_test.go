package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi"
)

// fakeSigner signs empty tokens and publishes keySet.
type fakeSigner struct{ keySet jwk.Set }

func (f fakeSigner) KeySet() jwk.Set { return f.keySet }

func (fakeSigner) Sign(jwt.Token) ([]byte, error) { return nil, nil }

// panicSigner panics when signing to exercise the recovery middleware.
type panicSigner struct{ fakeSigner }

func (panicSigner) Sign(jwt.Token) ([]byte, error) { panic("boom") }

// serve sends req to the API backed by s.
func serve(s httpapi.Signer, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	httpapi.New(s).ServeHTTP(w, req)

	return w
}

func TestNew(t *testing.T) {
	t.Parallel()

	t.Run("responds to health checks", func(t *testing.T) {
		t.Parallel()

		w := serve(fakeSigner{}, httptest.NewRequest(http.MethodGet, "/health", nil))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, ".", w.Body.String())
	})

	t.Run("serves the given key set", func(t *testing.T) {
		t.Parallel()

		key, err := jwk.Import[jwk.Key]([]byte("secret"))
		require.NoError(t, err)

		set := jwk.NewSet()
		require.NoError(t, set.AddKey(key))

		w := serve(fakeSigner{keySet: set}, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}`, w.Body.String())
	})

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
			wantBody:   `{"error": "method not allowed", "statusCode": 405}`,
		},
		{
			name:       "returns method not allowed status for POST on the JWKS endpoint",
			method:     http.MethodPost,
			path:       "/.well-known/jwks.json",
			wantStatus: http.StatusMethodNotAllowed,
			wantBody:   `{"error": "method not allowed", "statusCode": 405}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := serve(fakeSigner{}, httptest.NewRequest(tt.method, tt.path, nil))

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
			assert.JSONEq(t, tt.wantBody, w.Body.String())
		})
	}

	t.Run("recovers from panics", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := serve(panicSigner{}, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}
