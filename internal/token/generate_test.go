package token_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/token"
)

func rsaAlgs() []jwa.SignatureAlgorithm {
	return []jwa.SignatureAlgorithm{
		jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
	}
}

func TestGenerateRawKey(t *testing.T) {
	t.Parallel()

	for _, alg := range rsaAlgs() {
		t.Run(fmt.Sprintf("generates a %s key", alg), func(t *testing.T) {
			t.Parallel()

			key, err := token.GeneratePrivateKey(alg, 2048)
			require.NoError(t, err)
			assert.IsType(t, &rsa.PrivateKey{}, key)
		})
	}

	for alg, curve := range map[jwa.SignatureAlgorithm]elliptic.Curve{
		jwa.ES256(): elliptic.P256(),
		jwa.ES384(): elliptic.P384(),
		jwa.ES512(): elliptic.P521(),
	} {
		t.Run(fmt.Sprintf("generates a %s key", alg), func(t *testing.T) {
			t.Parallel()

			key, err := token.GeneratePrivateKey(alg, 2048)
			require.NoError(t, err)

			ecdsaKey, ok := key.(*ecdsa.PrivateKey)
			require.True(t, ok)
			assert.Equal(t, curve, ecdsaKey.Curve)
		})
	}

	t.Run("returns an error for unsupported algorithms", func(t *testing.T) {
		t.Parallel()

		key, err := token.GeneratePrivateKey(jwa.HS256(), 2048)
		assert.Nil(t, key)
		require.ErrorIs(t, err, token.ErrUnsupportedAlgorithm)
		assert.EqualError(t, err, "unsupported algorithm: HS256")
	})
}
