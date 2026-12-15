package httpapi_test

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"log/slog"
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
			req := httptest.NewRequest(tt.method, tt.path, nil)
			httpapi.New(&fakeSigner{}, discardLogger()).ServeHTTP(w, req)

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
			assert.JSONEq(t, tt.wantBody, w.Body.String())
		})
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// recordLogs returns a logger writing JSON lines to the returned buffer.
func recordLogs() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer

	return slog.New(slog.NewJSONHandler(&buf, nil)), &buf
}

// onlyLog decodes the only log record written to buf.
func onlyLog(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	require.Len(t, lines, 1, "expected exactly one log record, got: %s", buf)

	var record map[string]any
	require.NoError(t, json.Unmarshal(lines[0], &record))

	return record
}

func TestHealth(t *testing.T) {
	t.Parallel()

	logger, logs := recordLogs()
	w := httptest.NewRecorder()
	httpapi.New(&fakeSigner{}, logger).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, ".", w.Body.String())
	assert.Empty(t, logs.String(), "health checks should not be logged")
}

func TestLogsRequests(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, method, path, body string
		wantLevel, wantMsg       string
		wantResponseError        string // absent if unset
	}{
		{
			name:      "logs a successful request without error keys",
			method:    http.MethodPost,
			path:      "/jwt/sign",
			body:      "{}",
			wantLevel: "INFO",
			wantMsg:   "POST /jwt/sign => HTTP 200",
		},
		{
			name:              "logs a client error as response_error",
			method:            http.MethodGet,
			path:              "/unknown",
			wantLevel:         "WARN",
			wantMsg:           "GET /unknown => HTTP 404",
			wantResponseError: "not found",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			logger, logs := recordLogs()
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Request-ID", "req-1")

			w := httptest.NewRecorder()
			httpapi.New(&fakeSigner{signed: []byte("signed-token")}, logger).ServeHTTP(w, req)

			assert.Equal(t, "req-1", w.Header().Get("X-Request-ID"))

			record := onlyLog(t, logs)
			assert.Equal(t, tt.wantLevel, record["level"])
			assert.Contains(t, record["msg"], tt.wantMsg)
			assert.Equal(t, "req-1", record["request_id"])
			assert.NotContains(t, record, "error", "error is reserved for failures in serving the request")

			if tt.wantResponseError == "" {
				assert.NotContains(t, record, "response_error")
			} else {
				assert.Equal(t, tt.wantResponseError, record["response_error"])
			}
		})
	}
}

func TestGeneratesRequestID(t *testing.T) {
	t.Parallel()

	logger, logs := recordLogs()
	w := httptest.NewRecorder()
	httpapi.New(&fakeSigner{}, logger).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/unknown", nil))

	id := w.Header().Get("X-Request-ID")
	assert.NotEmpty(t, id)
	assert.Equal(t, id, onlyLog(t, logs)["request_id"])
}

var errMarshal = errors.New("unmarshalable key")

// keySet renames the embedded field, which would otherwise shadow the jwk.Set.Set method.
type keySet = jwk.Set

// unmarshalableSet fails to marshal, to exercise responses that cannot be encoded.
type unmarshalableSet struct{ keySet }

func (unmarshalableSet) MarshalJSON() ([]byte, error) { return nil, errMarshal }

func TestMarshalErrors(t *testing.T) {
	t.Parallel()

	logger, logs := recordLogs()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	httpapi.New(&fakeSigner{keySet: unmarshalableSet{}}, logger).ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.JSONEq(t, `{"error": "internal server error", "statusCode": 500}`, w.Body.String())

	record := onlyLog(t, logs)
	assert.Equal(t, "ERROR", record["level"])
	assert.Equal(t, "internal server error", record["response_error"])
	assert.Contains(t, record["error"], errMarshal.Error())
}

// panicSigner panics when the key set is requested to exercise the recovery middleware.
type panicSigner struct{ fakeSigner }

func (panicSigner) KeySet() jwk.Set { panic("boom") }

func TestRecoversFromPanics(t *testing.T) {
	t.Parallel()

	logger, logs := recordLogs()
	w := httptest.NewRecorder()
	httpapi.New(&panicSigner{}, logger).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))

	assert.Equal(t, http.StatusInternalServerError, w.Code)

	record := onlyLog(t, logs)
	assert.Equal(t, "ERROR", record["level"])
	assert.Equal(t, "panic: boom", record["error"])
	assert.Contains(t, record["stack_trace"], "KeySet")
}
