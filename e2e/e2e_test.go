//go:build e2e

package e2e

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

var signPath string
var jwksPath string
var healthPath string

func init() {
	signPath, _ = url.JoinPath(os.Getenv("API_URL"), "/jwt/sign")
	jwksPath, _ = url.JoinPath(os.Getenv("API_URL"), "/.well-known/jwks.json")
	healthPath, _ = url.JoinPath(os.Getenv("API_URL"), "/health")
}

func TestHandlers(t *testing.T) {
	var token string
	var keySet jwk.Set

	t.Run("returns a signed JWT", func(t *testing.T) {
		body := `{"sub": "john.doe"}`

		res, err := http.Post(signPath, "application/json", strings.NewReader(body))

		require.NoError(t, err)
		assert.Equal(t, http.StatusCreated, res.StatusCode)

		var data map[string]string
		err = json.NewDecoder(res.Body).Decode(&data)
		res.Body.Close()
		token = data["jwt"]

		require.NoError(t, err)
		assert.NotNil(t, token)
	})

	t.Run("the server exposes a valid JWKS endpoint", func(t *testing.T) {
		client := http.Client{Timeout: 5 * time.Second}
		res, err := client.Get(jwksPath)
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
	t.Run("the server exposes a health endpoint", func(t *testing.T) {
		res, err := http.Get(healthPath)

		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
	})
}
