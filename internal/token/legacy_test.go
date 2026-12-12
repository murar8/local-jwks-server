package token_test

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/token"
)

func TestAllowLegacyRSAKeys(t *testing.T) {
	t.Parallel()

	require.NoError(t, token.AllowLegacyRSAKeys())

	for _, bits := range []int{1024, 2047} {
		raw, err := rsa.GenerateKey(rand.Reader, bits)
		require.NoError(t, err)

		_, err = token.FromRawKey(raw, &config.JWK{Alg: jwa.RS256()})
		require.NoError(t, err, "%d-bit key", bits)
	}
}
