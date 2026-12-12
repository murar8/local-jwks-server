package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/handler"
	"github.com/murar8/local-jwks-server/internal/token"
)

func makeTokenService(t *testing.T) *token.Service {
	t.Helper()

	cfg := config.JWK{Alg: jwa.RS256()}
	raw, err := token.GeneratePrivateKey(cfg.Alg, 2048)
	require.NoError(t, err)
	ts, err := token.FromRawKey(raw, &cfg)
	require.NoError(t, err)

	return ts
}

func sign(t *testing.T, ts *token.Service, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)

	w := httptest.NewRecorder()
	handler.New(ts).HandleSign(w, req)

	return w
}

func TestHandleJWKS(t *testing.T) {
	t.Parallel()

	t.Run("serializes the supplied JWK set", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
		w := httptest.NewRecorder()
		handler.New(makeTokenService(t)).HandleJWKS(w, req)

		var data struct {
			Keys []struct {
				Use string `json:"use"`
				Kty string `json:"kty"`
				Alg string `json:"alg"`
			} `json:"keys"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		require.Len(t, data.Keys, 1)
		assert.Equal(t, "sig", data.Keys[0].Use)
		assert.Equal(t, "RSA", data.Keys[0].Kty)
		assert.Equal(t, "RS256", data.Keys[0].Alg)
	})
}

func TestHandleSign(t *testing.T) {
	t.Parallel()

	const unsupportedMediaTypeBody = `{"error": "content type must be application/json", "statusCode": 415}`

	ts := makeTokenService(t)

	t.Run("generates a signed jwt with the provided payload", func(t *testing.T) {
		t.Parallel()

		w := sign(t, ts, "application/json", `{"sub": "john_doe", "custom": "value"}`)

		var data handler.HandleSignResponse
		require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
		assert.Equal(t, http.StatusOK, w.Code)

		parsed, err := jwt.ParseString(data.Jwt, jwt.WithKeySet(ts.KeySet()))

		require.NoError(t, err)

		sub, _ := parsed.Subject()
		assert.Equal(t, "john_doe", sub)

		custom, err := jwt.Get[string](parsed, "custom")
		require.NoError(t, err)
		assert.Equal(t, "value", custom)
	})

	for _, tt := range []struct {
		name, contentType, body string
		wantStatus              int
		wantBody                string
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
			wantBody:   unsupportedMediaTypeBody,
		},
		{
			name:        "returns unsupported media type status if the content type is not JSON",
			contentType: "text/plain",
			body:        "{}",
			wantStatus:  http.StatusUnsupportedMediaType,
			wantBody:    unsupportedMediaTypeBody,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := sign(t, ts, tt.contentType, tt.body)

			assert.Equal(t, tt.wantStatus, w.Code)

			if tt.wantBody != "" {
				assert.JSONEq(t, tt.wantBody, w.Body.String())
			}
		})
	}

	t.Run("returns content too large status if the payload exceeds the size limit", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader(`{"sub": "john_doe"}`))
		req.Header.Set("Content-Type", "application/json")

		w := httptest.NewRecorder()
		req.Body = http.MaxBytesReader(w, req.Body, 4)
		handler.New(ts).HandleSign(w, req)

		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	})

	t.Run("returns unprocessable entity status if the payload is not an object", func(t *testing.T) {
		t.Parallel()

		w := sign(t, ts, "application/json", `"invalid"`)

		var data handler.ErrorResponse
		require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
		assert.Equal(t, http.StatusUnprocessableEntity, w.Code)
		assert.Equal(t, http.StatusUnprocessableEntity, data.StatusCode)
		assert.NotEmpty(t, data.Error)
	})
}
