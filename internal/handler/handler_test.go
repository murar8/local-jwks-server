package handler_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/handler"
)

var errSigningFailed = errors.New("signing failed")

type stubTokenService struct {
	set    jwk.Set
	signed []byte
	err    error
	got    jwt.Token
}

func (s *stubTokenService) KeySet() jwk.Set { return s.set }

func (s *stubTokenService) SignToken(t jwt.Token) ([]byte, error) {
	s.got = t

	return s.signed, s.err
}

func serve(ts handler.TokenService, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler.NewRouter(ts).ServeHTTP(w, req)

	return w
}

func sign(ts handler.TokenService, contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)

	return serve(ts, req)
}

func TestJWKS(t *testing.T) {
	t.Parallel()

	t.Run("serializes the supplied JWK set", func(t *testing.T) {
		t.Parallel()

		key, err := jwk.Import[jwk.Key]([]byte("secret"))
		require.NoError(t, err)

		set := jwk.NewSet()
		require.NoError(t, set.AddKey(key))

		w := serve(&stubTokenService{set: set}, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.JSONEq(t, `{"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}`, w.Body.String())
	})
}

func TestSign(t *testing.T) {
	t.Parallel()

	t.Run("signs the provided payload", func(t *testing.T) {
		t.Parallel()

		ts := &stubTokenService{signed: []byte("signed")}
		w := sign(ts, "application/json", `{"sub": "john_doe", "custom": "value"}`)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"jwt": "signed"}`, w.Body.String())

		sub, _ := ts.got.Subject()
		assert.Equal(t, "john_doe", sub)

		custom, err := jwt.Get[string](ts.got, "custom")
		require.NoError(t, err)
		assert.Equal(t, "value", custom)
	})

	for _, tt := range []struct {
		name, contentType, body string
		err                     error
		wantStatus              int
		wantError               string
	}{
		{
			name:        "returns unprocessable entity status if a claim is invalid",
			contentType: "application/json",
			body:        `{"iat": "invalid"}`,
			wantStatus:  http.StatusUnprocessableEntity,
		},
		{
			name:        "returns bad request status if the payload has trailing data",
			contentType: "application/json",
			body:        "{} garbage",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "returns bad request status if the payload is empty",
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "returns bad request status if the payload is truncated",
			contentType: "application/json",
			body:        "{",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "accepts a content type with parameters",
			contentType: "application/json; charset=utf-8",
			body:        "{}",
			wantStatus:  http.StatusOK,
		},
		{
			name:        "accepts a content type in mixed case",
			contentType: "Application/JSON",
			body:        "{}",
			wantStatus:  http.StatusOK,
		},
		{
			name:       "returns unsupported media type status if the content type is missing",
			body:       "{}",
			wantStatus: http.StatusUnsupportedMediaType,
			wantError:  "content type must be application/json",
		},
		{
			name:        "returns unsupported media type status if the content type is not JSON",
			contentType: "text/plain",
			body:        "{}",
			wantStatus:  http.StatusUnsupportedMediaType,
			wantError:   "content type must be application/json",
		},
		{
			name:        "returns unprocessable entity status if the payload is not an object",
			contentType: "application/json",
			body:        `"invalid"`,
			wantStatus:  http.StatusUnprocessableEntity,
		},
		{
			name:        "returns internal server error status if signing fails",
			contentType: "application/json",
			body:        "{}",
			err:         errSigningFailed,
			wantStatus:  http.StatusInternalServerError,
			wantError:   "signing failed",
		},
		{
			name:        "returns content too large status if the payload exceeds the size limit",
			contentType: "application/json",
			body:        strings.Repeat(" ", 2<<20), // Well above the router's 1 MiB request limit.
			wantStatus:  http.StatusRequestEntityTooLarge,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := sign(&stubTokenService{err: tt.err}, tt.contentType, tt.body)

			assert.Equal(t, tt.wantStatus, w.Code)

			if tt.wantStatus < http.StatusBadRequest {
				return
			}

			var data struct {
				Error      string `json:"error"`
				StatusCode int    `json:"statusCode"`
			}
			require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
			assert.Equal(t, tt.wantStatus, data.StatusCode)

			if tt.wantError != "" {
				assert.Equal(t, tt.wantError, data.Error)
			} else {
				assert.NotEmpty(t, data.Error)
			}
		})
	}
}
