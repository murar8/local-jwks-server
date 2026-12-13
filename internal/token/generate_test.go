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

func TestFromRandomKey(t *testing.T) {
	t.Parallel()

	// jwx v4 rejects keys under 2048 bits by default, crypto/rsa accepts them.
	for bits, algs := range map[int][]jwa.SignatureAlgorithm{
		1024: {jwa.RS256()},
		2047: {jwa.RS256()},
		2048: rsaAlgs(),
	} {
		for _, alg := range algs {
			t.Run(fmt.Sprintf("generates a %d-bit %s key", bits, alg), func(t *testing.T) {
				t.Parallel()

				ts, err := token.FromRandomKey(token.Options{Alg: alg}, token.KeyGenOptions{RSABits: bits})
				require.NoError(t, err)

				key, ok := publicKey(t, ts).(*rsa.PublicKey)
				require.True(t, ok)
				assert.Equal(t, bits, key.N.BitLen())
			})
		}
	}

	for alg, curve := range map[jwa.SignatureAlgorithm]elliptic.Curve{
		jwa.ES256(): elliptic.P256(),
		jwa.ES384(): elliptic.P384(),
		jwa.ES512(): elliptic.P521(),
	} {
		t.Run(fmt.Sprintf("generates a %s key", alg), func(t *testing.T) {
			t.Parallel()

			ts, err := token.FromRandomKey(token.Options{Alg: alg}, token.KeyGenOptions{})
			require.NoError(t, err)

			key, ok := publicKey(t, ts).(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.Equal(t, curve, key.Curve)
		})
	}

	// PS512 needs a 1034-bit modulus.
	t.Run("returns an error for RSA keys too small for the algorithm", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromRandomKey(token.Options{Alg: jwa.PS512()}, token.KeyGenOptions{RSABits: 1024})
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrUnusableKey)
	})

	t.Run("returns an error for insecure RSA key sizes", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromRandomKey(token.Options{Alg: jwa.RS256()}, token.KeyGenOptions{RSABits: 512})
		assert.Nil(t, ts)
		require.ErrorContains(t, err, "failed to generate RSA key")
	})

	for _, alg := range []jwa.SignatureAlgorithm{jwa.HS256(), {}} {
		t.Run(fmt.Sprintf("returns an error for unsupported algorithm %q", alg), func(t *testing.T) {
			t.Parallel()

			ts, err := token.FromRandomKey(token.Options{Alg: alg}, token.KeyGenOptions{RSABits: 2048})
			assert.Nil(t, ts)
			require.ErrorIs(t, err, token.ErrUnsupportedAlgorithm)
		})
	}
}
