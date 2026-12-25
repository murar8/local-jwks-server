package keys_test

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/keys"
)

func TestGenerate(t *testing.T) {
	t.Parallel()

	for _, alg := range rsaAlgs() {
		t.Run(fmt.Sprintf("generates a %s key", alg), func(t *testing.T) {
			t.Parallel()

			key, err := keys.Generate(alg, keys.GenerateOptions{RSAKeySize: 2048})
			require.NoError(t, err)
			assert.IsType(t, &rsa.PrivateKey{}, key)
		})
	}

	for _, tt := range ecdsaCases() {
		t.Run(fmt.Sprintf("generates a %s key", tt.alg), func(t *testing.T) {
			t.Parallel()

			key, err := keys.Generate(tt.alg, keys.GenerateOptions{})
			require.NoError(t, err)

			ecdsaKey, ok := key.(*ecdsa.PrivateKey)
			require.True(t, ok)
			assert.Equal(t, tt.curve, ecdsaKey.Curve)
		})
	}

	t.Run("returns an error for unsupported algorithms", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Generate(jwa.HS256(), keys.GenerateOptions{})
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrUnsupportedAlgorithm)
		assert.EqualError(t, err, "unsupported algorithm: HS256")
	})

	t.Run("returns an error for RSA keys below the crypto/rsa minimum", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Generate(jwa.RS256(), keys.GenerateOptions{RSAKeySize: 512})
		assert.Nil(t, key)
		require.ErrorContains(t, err, "failed to generate RSA key")
	})
}
