package decode_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi/decode"
)

const limit = 32

var (
	errRead      = errors.New("connection reset")
	errUnmarshal = errors.New("bad value")
)

// failing rejects any value, as jwx does for invalid claims.
type failing struct{}

func (*failing) UnmarshalJSON([]byte) error { return errUnmarshal }

// decodeJSON decodes body sent with contentType into v, limiting the body to limit bytes.
func decodeJSON(contentType string, body io.Reader, v any) *decode.Failure {
	r := httptest.NewRequest(http.MethodPost, "/", body)
	r.Header.Set("Content-Type", contentType)
	r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, limit)

	return decode.JSON(r, v)
}

func TestJSON(t *testing.T) {
	t.Parallel()

	t.Run("decodes the body into the value", func(t *testing.T) {
		t.Parallel()

		var v map[string]int
		require.Nil(t, decodeJSON("application/json", strings.NewReader(`{"a": 1}`), &v))
		assert.Equal(t, map[string]int{"a": 1}, v)
	})

	t.Run("returns bad request status if reading the body fails", func(t *testing.T) {
		t.Parallel()

		failure := decodeJSON("application/json", iotest.ErrReader(errRead), &map[string]any{})
		assert.Equal(t, &decode.Failure{Status: http.StatusBadRequest, Msg: "connection reset"}, failure)
	})

	t.Run("returns unprocessable entity status with the cause if the value rejects the payload", func(t *testing.T) {
		t.Parallel()

		failure := decodeJSON("application/json", strings.NewReader("{}"), &failing{})
		assert.Equal(t, &decode.Failure{Status: http.StatusUnprocessableEntity, Msg: "bad value"}, failure)
	})

	t.Run("accepts a payload of exactly the size limit", func(t *testing.T) {
		t.Parallel()

		body := "{}" + strings.Repeat(" ", limit-2)
		failure := decodeJSON("application/json", strings.NewReader(body), &map[string]any{})
		assert.Nil(t, failure)
	})

	for _, tt := range []struct {
		name, contentType string
		want              *decode.Failure
	}{
		{
			name:        "accepts a content type with parameters",
			contentType: "application/json; charset=utf-8",
		},
		{
			name:        "accepts a content type in mixed case",
			contentType: "Application/JSON",
		},
		{
			name: "returns unsupported media type status if the content type is missing",
			want: &decode.Failure{Status: http.StatusUnsupportedMediaType, Msg: "content type must be application/json"},
		},
		{
			name:        "returns unsupported media type status if the content type is not JSON",
			contentType: "text/plain",
			want:        &decode.Failure{Status: http.StatusUnsupportedMediaType, Msg: "content type must be application/json"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(
				t,
				tt.want,
				decodeJSON(tt.contentType, strings.NewReader("{}"), &map[string]any{}),
			)
		})
	}

	for _, tt := range []struct {
		name, body string
		wantStatus int
	}{
		{
			"returns content too large status if the payload exceeds the size limit",
			"{}" + strings.Repeat(" ", limit-1),
			http.StatusRequestEntityTooLarge,
		},
		{
			"returns content too large status if the oversized payload is also malformed",
			"{} garbage" + strings.Repeat(" ", limit),
			http.StatusRequestEntityTooLarge,
		},
		{
			"returns unprocessable entity status if the payload has the wrong shape",
			"[]",
			http.StatusUnprocessableEntity,
		},
		{
			"returns unprocessable entity status if the payload has duplicate keys",
			`{"a": 1, "a": 2}`,
			http.StatusUnprocessableEntity,
		},
		{
			"returns bad request status if the payload has trailing data",
			"{} garbage",
			http.StatusBadRequest,
		},
		{
			"returns bad request status if the payload is empty",
			"",
			http.StatusBadRequest,
		},
		{
			"returns bad request status if the payload contains invalid UTF-8",
			"{\"a\": \"\xff\"}",
			http.StatusBadRequest,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			failure := decodeJSON("application/json", strings.NewReader(tt.body), &map[string]any{})
			require.NotNil(t, failure)
			assert.Equal(t, tt.wantStatus, failure.Status)
			assert.NotEmpty(t, failure.Msg)
		})
	}
}
