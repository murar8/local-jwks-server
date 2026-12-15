package httpapi_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi"
)

var errSign = errors.New("signing failed")

func sign(t *testing.T, s httpapi.Signer, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)

	w := httptest.NewRecorder()
	httpapi.New(s).ServeHTTP(w, req)

	return w
}

// assertErrorBody checks the exact error response shape; the message comes from
// the JSON decoder and is only required to be present.
func assertErrorBody(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()

	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))

	msg, _ := body["error"].(string)
	assert.NotEmpty(t, msg)
	assert.Equal(t, map[string]any{"error": msg, "statusCode": float64(status)}, body)
}

func TestHandleSign(t *testing.T) {
	t.Parallel()

	t.Run("signs the provided claims and returns the signed token", func(t *testing.T) {
		t.Parallel()

		s := &fakeSigner{signed: []byte("signed-token")}
		w := sign(t, s, "application/json", `{"sub": "john_doe", "custom": "value"}`)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"jwt": "signed-token"}`, w.Body.String())
		require.NotNil(t, s.got)

		sub, _ := s.got.Subject()
		assert.Equal(t, "john_doe", sub)

		custom, err := jwt.Get[string](s.got, "custom")
		require.NoError(t, err)
		assert.Equal(t, "value", custom)
	})

	t.Run("returns internal server error status if signing fails", func(t *testing.T) {
		t.Parallel()

		w := sign(t, &fakeSigner{err: errSign}, "application/json", "{}")

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.JSONEq(t, `{"error": "signing failed", "statusCode": 500}`, w.Body.String())
	})

	const unsupportedMediaTypeBody = `{"error": "content type must be application/json", "statusCode": 415}`

	for _, tt := range []struct {
		name, contentType string
		wantStatus        int
		wantBody          string
	}{
		{
			name:        "accepts a content type with parameters",
			contentType: "application/json; charset=utf-8",
			wantStatus:  http.StatusOK,
			wantBody:    `{"jwt": "signed-token"}`,
		},
		{
			name:        "accepts a content type in mixed case",
			contentType: "Application/JSON",
			wantStatus:  http.StatusOK,
			wantBody:    `{"jwt": "signed-token"}`,
		},
		{
			name:       "returns unsupported media type status if the content type is missing",
			wantStatus: http.StatusUnsupportedMediaType,
			wantBody:   unsupportedMediaTypeBody,
		},
		{
			name:        "returns unsupported media type status if the content type is not JSON",
			contentType: "text/plain",
			wantStatus:  http.StatusUnsupportedMediaType,
			wantBody:    unsupportedMediaTypeBody,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := sign(t, &fakeSigner{signed: []byte("signed-token")}, tt.contentType, "{}")

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.JSONEq(t, tt.wantBody, w.Body.String())
		})
	}

	const maxBodySize = 1 << 20

	for _, tt := range []struct {
		name, body string
		wantStatus int
	}{
		{
			name:       "returns unprocessable entity status if a claim is invalid",
			body:       `{"iat": "invalid"}`,
			wantStatus: http.StatusUnprocessableEntity,
		},
		{
			name:       "returns unprocessable entity status if the payload is not an object",
			body:       `"invalid"`,
			wantStatus: http.StatusUnprocessableEntity,
		},
		{
			name:       "returns bad request status if the payload has trailing data",
			body:       "{} garbage",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "returns bad request status if the payload is empty",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "returns bad request status if the payload is truncated",
			body:       "{",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "returns content too large status if the payload exceeds the size limit",
			body:       strings.Repeat(" ", maxBodySize+1),
			wantStatus: http.StatusRequestEntityTooLarge,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := sign(t, &fakeSigner{}, "application/json", tt.body)

			assert.Equal(t, tt.wantStatus, w.Code)
			assertErrorBody(t, w, tt.wantStatus)
		})
	}
}
