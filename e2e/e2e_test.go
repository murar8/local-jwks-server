//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const timeout = 5 * time.Second

func endpoint(t *testing.T, path string) string {
	t.Helper()

	u, err := url.JoinPath(os.Getenv("API_URL"), path)
	require.NoError(t, err)

	return u
}

//nolint:paralleltest // subtests share state, must run in order
func TestHandlers(t *testing.T) {
	client := &http.Client{Timeout: timeout}

	var (
		token  string
		keySet jwk.Set
	)

	t.Run("returns a signed JWT", func(t *testing.T) {
		body := `{"sub": "john.doe"}`

		res, err := client.Post(endpoint(t, "/jwt/sign"), "application/json", strings.NewReader(body))

		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)

		var data map[string]string

		err = json.NewDecoder(res.Body).Decode(&data)
		res.Body.Close()

		token = data["jwt"]

		require.NoError(t, err)
		assert.NotEmpty(t, token)
	})

	t.Run("the server exposes a valid JWKS endpoint", func(t *testing.T) {
		res, err := client.Get(endpoint(t, "/.well-known/jwks.json"))
		require.NoError(t, err)

		defer res.Body.Close()

		require.Equal(t, http.StatusOK, res.StatusCode)

		keySet, err = jwk.ParseReader(res.Body)

		require.NoError(t, err)
		assert.NotNil(t, keySet)
	})

	t.Run("the JWT can be validated against the JWKS endpoint", func(t *testing.T) {
		parsed, err := jwt.Parse([]byte(token), jwt.WithKeySet(keySet))

		require.NoError(t, err)
		assert.NotNil(t, parsed)
	})
}

func TestHealth(t *testing.T) {
	t.Parallel()

	client := &http.Client{Timeout: timeout}

	t.Run("the server exposes a health endpoint", func(t *testing.T) {
		t.Parallel()

		res, err := client.Get(endpoint(t, "/health"))
		require.NoError(t, err)
		res.Body.Close()

		assert.Equal(t, http.StatusOK, res.StatusCode)
	})
}
