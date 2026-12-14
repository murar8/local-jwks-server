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

func TestSignedJWTValidatesAgainstJWKS(t *testing.T) {
	t.Parallel()

	client := &http.Client{Timeout: timeout}

	res, err := client.Post(endpoint(t, "/jwt/sign"), "application/json", strings.NewReader(`{"sub": "john.doe"}`))
	require.NoError(t, err)

	defer res.Body.Close()

	require.Equal(t, http.StatusOK, res.StatusCode)

	var data map[string]string
	require.NoError(t, json.NewDecoder(res.Body).Decode(&data))

	res, err = client.Get(endpoint(t, "/.well-known/jwks.json"))
	require.NoError(t, err)

	defer res.Body.Close()

	require.Equal(t, http.StatusOK, res.StatusCode)

	keySet, err := jwk.ParseReader(res.Body)
	require.NoError(t, err)

	_, err = jwt.Parse([]byte(data["jwt"]), jwt.WithKeySet(keySet))
	require.NoError(t, err)
}

func TestHealth(t *testing.T) {
	t.Parallel()

	client := &http.Client{Timeout: timeout}

	res, err := client.Get(endpoint(t, "/health"))
	require.NoError(t, err)
	res.Body.Close()

	assert.Equal(t, http.StatusOK, res.StatusCode)
}
