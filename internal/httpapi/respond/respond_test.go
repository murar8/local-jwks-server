package respond_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/murar8/local-jwks-server/internal/httpapi/respond"
)

func TestJSON(t *testing.T) {
	t.Parallel()

	t.Run("writes the value as JSON with status", func(t *testing.T) {
		t.Parallel()

		w := httptest.NewRecorder()
		respond.JSON(w, http.StatusCreated, map[string]string{"a": "b"})

		assert.Equal(t, http.StatusCreated, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.JSONEq(t, `{"a": "b"}`, w.Body.String())
		assert.True(t, strings.HasSuffix(w.Body.String(), "\n"), "body should end with a newline")
	})
}

func TestError(t *testing.T) {
	t.Parallel()

	t.Run("writes the message and status as JSON", func(t *testing.T) {
		t.Parallel()

		w := httptest.NewRecorder()
		respond.Error(w, http.StatusTeapot, "boom")

		assert.Equal(t, http.StatusTeapot, w.Code)
		assert.JSONEq(t, `{"error": "boom", "statusCode": 418}`, w.Body.String())
	})
}

func TestStatus(t *testing.T) {
	t.Parallel()

	t.Run("responds with the status text as error message", func(t *testing.T) {
		t.Parallel()

		w := httptest.NewRecorder()
		respond.Status(http.StatusMethodNotAllowed)(w, httptest.NewRequest(http.MethodGet, "/", nil))

		assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
		assert.JSONEq(t, `{"error": "method not allowed", "statusCode": 405}`, w.Body.String())
	})
}
