package httpapi_test

import (
	"io"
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

// postSign posts a JSON body of size bytes to the sign endpoint of a real server, which unlike a recorder can be
// told to close the connection.
func postSign(t *testing.T, size int) *http.Response {
	t.Helper()

	srv := httptest.NewServer(httpapi.New(fakeSigner{}))
	t.Cleanup(srv.Close)

	body := strings.NewReader("{}" + strings.Repeat(" ", size-2))
	res, err := srv.Client().Post(srv.URL+"/jwt/sign", "application/json", body)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })

	return res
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

	t.Run("accepts a payload of exactly 1 MiB", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, http.StatusOK, postSign(t, 1<<20).StatusCode)
	})

	t.Run("returns content too large status and closes the connection over 1 MiB", func(t *testing.T) {
		t.Parallel()

		res := postSign(t, 1<<20+1)
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)

		assert.Equal(t, http.StatusRequestEntityTooLarge, res.StatusCode)
		assert.JSONEq(t, `{"error": "http: request body too large", "statusCode": 413}`, string(body))
		assert.True(t, res.Close, "expected Connection: close")
	})

	t.Run("recovers from panics", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := serve(panicSigner{}, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}
