package jwks_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi/jwks"
)

func TestHandler(t *testing.T) {
	t.Parallel()

	t.Run("responds with the key set", func(t *testing.T) {
		t.Parallel()

		key, err := jwk.Import[jwk.Key]([]byte("secret"))
		require.NoError(t, err)

		set := jwk.NewSet()
		require.NoError(t, set.AddKey(key))

		w := httptest.NewRecorder()
		jwks.Handler(set)(w, httptest.NewRequest(http.MethodGet, "/", nil))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.JSONEq(t, `{"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}`, w.Body.String())
	})
}
