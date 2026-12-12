package handler_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/handler"
	"github.com/murar8/local-jwks-server/internal/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeTokenService(t *testing.T) *token.Service {
	t.Helper()
	cfg := config.JWK{Alg: jwa.RS256(), KeyOps: jwk.KeyOperationList{"sign", "verify"}}
	raw, err := token.GeneratePrivateKey(cfg.Alg, 2048)
	require.NoError(t, err)
	ts, err := token.FromRawKey(raw, &cfg)
	require.NoError(t, err)
	return ts
}

func makeHandleJWKSRequest(ts *token.Service) *http.Response {
	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	w := httptest.NewRecorder()
	h := handler.New(ts)
	h.HandleJWKS(w, req)
	return w.Result()
}

func makeHandleSignRequest(t *testing.T, ts *token.Service, payload any) *http.Response {
	t.Helper()
	body, err := json.Marshal(payload)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/jwt/sign", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h := handler.New(ts)
	h.HandleSign(w, req)
	return w.Result()
}

func TestHandleJWKS(t *testing.T) {
	t.Parallel()

	t.Run("serializes the supplied JWK set", func(t *testing.T) {
		t.Parallel()

		ts := makeTokenService(t)
		res := makeHandleJWKSRequest(ts)

		var data struct {
			Keys []struct {
				Use string `json:"use"`
				Kty string `json:"kty"`
				Alg string `json:"alg"`
			} `json:"keys"`
		}
		err := json.NewDecoder(res.Body).Decode(&data)
		res.Body.Close()

		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
		require.Len(t, data.Keys, 1)
		assert.Equal(t, "sig", data.Keys[0].Use)
		assert.Equal(t, "RSA", data.Keys[0].Kty)
		assert.Equal(t, "RS256", data.Keys[0].Alg)
	})
}

func TestHandleSign(t *testing.T) {
	t.Parallel()

	t.Run("generates a signed jwt with the provided payload", func(t *testing.T) {
		t.Parallel()

		ts := makeTokenService(t)
		payload := map[string]string{"sub": "john_doe", "custom": "value"}
		res := makeHandleSignRequest(t, ts, payload)

		var data handler.HandleSignResponse
		err := json.NewDecoder(res.Body).Decode(&data)
		res.Body.Close()

		require.NoError(t, err)
		assert.Equal(t, http.StatusCreated, res.StatusCode)

		parsed, err := jwt.ParseString(data.Jwt, jwt.WithKeySet(ts.KeySet()))

		require.NoError(t, err)
		sub, _ := parsed.Subject()
		assert.Equal(t, "john_doe", sub)

		custom, err := jwt.Get[string](parsed, "custom")
		require.NoError(t, err)
		assert.Equal(t, "value", custom)
	})

	t.Run("returns unprocessable entity status if a claim is invalid", func(t *testing.T) {
		t.Parallel()

		payload := map[string]string{"iat": "invalid"}
		res := makeHandleSignRequest(t, makeTokenService(t), payload)
		res.Body.Close()

		assert.Equal(t, http.StatusUnprocessableEntity, res.StatusCode)
	})

	t.Run("returns unprocessable entity status if the payload has trailing data", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader("{} garbage"))
		w := httptest.NewRecorder()
		handler.New(makeTokenService(t)).HandleSign(w, req)

		assert.Equal(t, http.StatusUnprocessableEntity, w.Code)
	})

	t.Run("returns unprocessable entity status if the payload is malformed", func(t *testing.T) {
		t.Parallel()

		ts := makeTokenService(t)
		res := makeHandleSignRequest(t, ts, "invalid")

		var data handler.ErrorResponse
		err := json.NewDecoder(res.Body).Decode(&data)
		res.Body.Close()

		require.NoError(t, err)
		assert.Equal(t, http.StatusUnprocessableEntity, res.StatusCode)
		assert.Equal(t, http.StatusUnprocessableEntity, data.StatusCode)
		assert.NotEmpty(t, data.Error)
	})
}
