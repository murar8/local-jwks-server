package httpapi_test

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi"
)

var (
	errSign = errors.New("signing failed")
	errRead = errors.New("connection reset")
)

func sign(t *testing.T, s httpapi.Signer, logger *slog.Logger, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/jwt/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)

	w := httptest.NewRecorder()
	httpapi.New(s, logger).ServeHTTP(w, req)

	return w
}

// assertErrorBody checks the exact error response shape; an empty msg only
// requires the message to be present.
func assertErrorBody(t *testing.T, w *httptest.ResponseRecorder, status int, msg string) {
	t.Helper()

	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))

	if msg == "" {
		msg, _ = body["error"].(string)
		assert.NotEmpty(t, msg)
	}

	assert.Equal(t, map[string]any{"error": msg, "statusCode": float64(status)}, body)
}

func TestHandleSign(t *testing.T) {
	t.Parallel()

	t.Run("signs the provided claims and returns the signed token", func(t *testing.T) {
		t.Parallel()

		s := &fakeSigner{signed: []byte("signed-token")}
		w := sign(t, s, discardLogger(), "application/json", `{"sub": "john_doe", "custom": "value"}`)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"jwt": "signed-token"}`, w.Body.String())
		assert.True(t, strings.HasSuffix(w.Body.String(), "\n"), "body should end with a newline")
		require.NotNil(t, s.got)

		sub, _ := s.got.Subject()
		assert.Equal(t, "john_doe", sub)

		custom, err := jwt.Get[string](s.got, "custom")
		require.NoError(t, err)
		assert.Equal(t, "value", custom)
	})

	t.Run("returns internal server error status if signing fails", func(t *testing.T) {
		t.Parallel()

		logger, logs := recordLogs()
		w := sign(t, &fakeSigner{err: errSign}, logger, "application/json", "{}")

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.JSONEq(t, `{"error": "internal server error", "statusCode": 500}`, w.Body.String())

		record := onlyLog(t, logs)
		assert.Equal(t, "ERROR", record["level"])
		assert.Equal(t, "internal server error", record["response_error"])
		assert.Equal(t, errSign.Error(), record["error"])
	})

	t.Run("returns bad request status if reading the body fails", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "/jwt/sign", iotest.ErrReader(errRead))
		req.Header.Set("Content-Type", "application/json")

		w := httptest.NewRecorder()
		httpapi.New(&fakeSigner{}, discardLogger()).ServeHTTP(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(t, `{"error": "connection reset", "statusCode": 400}`, w.Body.String())
	})

	t.Run("returns request timeout status if the body is not sent in time", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "/jwt/sign", iotest.ErrReader(os.ErrDeadlineExceeded))
		req.Header.Set("Content-Type", "application/json")

		w := httptest.NewRecorder()
		httpapi.New(&fakeSigner{}, discardLogger()).ServeHTTP(w, req)

		assert.Equal(t, http.StatusRequestTimeout, w.Code)
		assert.JSONEq(t, `{"error": "i/o timeout", "statusCode": 408}`, w.Body.String())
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

			w := sign(t, &fakeSigner{signed: []byte("signed-token")}, discardLogger(), tt.contentType, "{}")

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.JSONEq(t, tt.wantBody, w.Body.String())
		})
	}

	const maxBodySize = 1 << 20

	for _, tt := range []struct {
		name, body string
		wantStatus int
		wantError  string // exact message; any non-empty message if unset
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
			wantError:  "expected '{' but got '\"'",
		},
		{
			name:       "returns unprocessable entity status if the payload is null",
			body:       "null",
			wantStatus: http.StatusUnprocessableEntity,
			wantError:  "expected '{' but got 'n'",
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
			name:       "returns unprocessable entity status if the payload has duplicate claims",
			body:       `{"sub": "a", "sub": "b"}`,
			wantStatus: http.StatusUnprocessableEntity,
		},
		{
			name:       "returns unprocessable entity status if a nested object has duplicate keys",
			body:       `{"x": {"a": 1, "a": 2}}`,
			wantStatus: http.StatusUnprocessableEntity,
		},
		{
			name:       "returns bad request status if the payload contains invalid UTF-8",
			body:       "{\"sub\": \"\xff\"}",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "returns content too large status if the payload exceeds the size limit",
			body:       strings.Repeat(" ", maxBodySize+1),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantError:  "http: request body too large",
		},
		{
			name:       "returns content too large status if the oversized payload is also malformed",
			body:       "{} garbage" + strings.Repeat(" ", maxBodySize),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantError:  "http: request body too large",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := sign(t, &fakeSigner{}, discardLogger(), "application/json", tt.body)

			assert.Equal(t, tt.wantStatus, w.Code)
			assertErrorBody(t, w, tt.wantStatus, tt.wantError)
		})
	}
}
