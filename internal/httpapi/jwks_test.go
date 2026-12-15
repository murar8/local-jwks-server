package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/httpapi"
)

func TestHandleJWKS(t *testing.T) {
	t.Parallel()

	key, err := jwk.Import[jwk.Key]([]byte("secret"))
	require.NoError(t, err)

	set := jwk.NewSet()
	require.NoError(t, set.AddKey(key))

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	w := httptest.NewRecorder()
	httpapi.New(&fakeSigner{keySet: set}, discardLogger()).ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}`, w.Body.String())
}
