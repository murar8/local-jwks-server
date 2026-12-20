package sign_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi/sign"
)

var errSign = errors.New("signing failed")

// fakeSigner returns canned results and records the token it was asked to sign.
type fakeSigner struct {
	signed []byte
	err    error
	got    jwt.Token
}

func (f *fakeSigner) Sign(t jwt.Token) ([]byte, error) {
	f.got = t

	return f.signed, f.err
}

// logRecorder collects log lines.
type logRecorder struct{ strings.Builder }

func (l *logRecorder) Print(v ...any) { fmt.Fprint(&l.Builder, v...) }

func post(s sign.Signer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	sign.Handler(s, &logRecorder{})(w, req)

	return w
}

func TestHandler(t *testing.T) {
	t.Parallel()

	t.Run("signs the provided claims and returns the signed token", func(t *testing.T) {
		t.Parallel()

		s := &fakeSigner{signed: []byte("signed-token")}
		w := post(s, `{"sub": "john_doe", "custom": "value"}`)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"jwt": "signed-token"}`, w.Body.String())
		require.NotNil(t, s.got)

		sub, _ := s.got.Subject()
		assert.Equal(t, "john_doe", sub)

		custom, err := jwt.Get[string](s.got, "custom")
		require.NoError(t, err)
		assert.Equal(t, "value", custom)
	})

	t.Run("returns internal server error status and logs the cause if signing fails", func(t *testing.T) {
		t.Parallel()

		ctx := context.WithValue(t.Context(), middleware.RequestIDKey, "req-42")
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")

		var logs logRecorder

		w := httptest.NewRecorder()
		sign.Handler(&fakeSigner{err: errSign}, &logs)(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.JSONEq(t, `{"error": "signing failed", "statusCode": 500}`, w.Body.String())
		assert.Equal(t, "[req-42] failed to sign token: signing failed", logs.String())
	})

	for _, tt := range []struct {
		name, body string
		wantStatus int
	}{
		{
			"returns unprocessable entity status if a claim is invalid",
			`{"iat": "invalid"}`,
			http.StatusUnprocessableEntity,
		},
		{
			"returns unprocessable entity status if the payload is null",
			"null",
			http.StatusUnprocessableEntity,
		},
		{
			"returns unprocessable entity status if a claim is duplicated",
			`{"sub": "a", "sub": "b"}`,
			http.StatusUnprocessableEntity,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := post(&fakeSigner{}, tt.body)

			assert.Equal(t, tt.wantStatus, w.Code)

			var body map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.NotEmpty(t, body["error"])
			assert.InDelta(t, tt.wantStatus, body["statusCode"], 0)
		})
	}
}
