package signer_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/signer"
)

// unsupportedKey is a [crypto.Signer] that jwx cannot import.
type unsupportedKey struct{}

func (unsupportedKey) Public() crypto.PublicKey { return nil }

func (unsupportedKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return raw
}

func newECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()

	raw, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	return raw
}

func newSigner(t *testing.T, opts signer.Options) *signer.Signer {
	t.Helper()

	s, err := signer.New(newRSAKey(t), opts)
	require.NoError(t, err)

	return s
}

func TestNew(t *testing.T) {
	t.Parallel()

	t.Run("accepts RSA keys below 2048 bits", func(t *testing.T) {
		t.Parallel()

		for _, bits := range []int{1024, 2047} {
			raw, err := rsa.GenerateKey(rand.Reader, bits)
			require.NoError(t, err)

			_, err = signer.New(raw, signer.Options{Alg: jwa.RS256()})
			require.NoError(t, err, "%d-bit key", bits)
		}
	})

	t.Run("rejects unsupported key types", func(t *testing.T) {
		t.Parallel()

		_, err := signer.New(unsupportedKey{}, signer.Options{Alg: jwa.RS256()})
		require.ErrorContains(t, err, "failed to parse key")
	})
}

func TestSigner_KeySet(t *testing.T) {
	t.Parallel()

	t.Run("returns a JWK key set", func(t *testing.T) {
		t.Parallel()

		opts := signer.Options{Alg: jwa.RS256()}
		set := newSigner(t, opts).KeySet()

		assert.Equal(t, 1, set.Len())

		key, ok := set.Key(0)
		require.True(t, ok)

		_, ok = key.KeyID()
		assert.True(t, ok)

		alg, _ := key.Algorithm()
		assert.Equal(t, opts.Alg, alg)

		private, err := jwk.IsPrivateKey(key)
		require.NoError(t, err)
		assert.False(t, private)
	})

	t.Run("sets use instead of key_ops when key_ops is not configured", func(t *testing.T) {
		t.Parallel()

		key, ok := newSigner(t, signer.Options{Alg: jwa.RS256()}).KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyOpsKey))

		use, _ := key.KeyUsage()
		assert.Equal(t, "sig", use)
	})

	for _, keyOps := range []jwk.KeyOperationList{{"verify"}, {"sign", "verify"}} {
		t.Run(fmt.Sprintf("sets key_ops instead of use when key_ops is %v", keyOps), func(t *testing.T) {
			t.Parallel()

			opts := signer.Options{Alg: jwa.RS256(), KeyOps: keyOps}
			key, ok := newSigner(t, opts).KeySet().Key(0)
			require.True(t, ok)

			assert.False(t, key.Has(jwk.KeyUsageKey))

			ops, _ := key.KeyOps()
			assert.Equal(t, opts.KeyOps, ops)
		})
	}
}

func TestSigner_Sign(t *testing.T) {
	t.Parallel()

	t.Run("fails when the algorithm does not match the key", func(t *testing.T) {
		t.Parallel()

		s, err := signer.New(newECDSAKey(t, elliptic.P256()), signer.Options{Alg: jwa.RS256()})
		require.NoError(t, err)

		_, err = s.Sign(jwt.New())
		require.ErrorContains(t, err, "failed to sign token")
	})

	t.Run("flattens audience when enabled", func(t *testing.T) {
		t.Parallel()

		s := newSigner(t, signer.Options{Alg: jwa.RS256(), FlattenAudience: true})
		payload, err := jwt.NewBuilder().Audience([]string{"single-audience"}).Build()
		require.NoError(t, err)

		tokenBytes, err := s.Sign(payload)
		require.NoError(t, err)

		msg, err := jws.Parse(tokenBytes)
		require.NoError(t, err)

		var claims map[string]any
		require.NoError(t, json.Unmarshal(msg.Payload(), &claims))
		assert.Equal(t, "single-audience", claims["aud"])
	})

	rsaKey := newRSAKey(t)
	p256 := newECDSAKey(t, elliptic.P256())
	p384 := newECDSAKey(t, elliptic.P384())
	p521 := newECDSAKey(t, elliptic.P521())

	// Key types and curves per RFC 7518 §3.1.
	for _, tt := range []struct {
		alg jwa.SignatureAlgorithm
		key crypto.Signer
	}{
		{jwa.RS256(), rsaKey}, {jwa.RS384(), rsaKey}, {jwa.RS512(), rsaKey},
		{jwa.PS256(), rsaKey}, {jwa.PS384(), rsaKey}, {jwa.PS512(), rsaKey},
		{jwa.ES256(), p256}, {jwa.ES384(), p384}, {jwa.ES512(), p521},
	} {
		t.Run(fmt.Sprintf("signs %s tokens verifiable with the published key set", tt.alg), func(t *testing.T) {
			t.Parallel()

			s, err := signer.New(tt.key, signer.Options{Alg: tt.alg})
			require.NoError(t, err)

			payload, err := jwt.NewBuilder().Subject("john-doe").Claim("name", "John Doe").Build()
			require.NoError(t, err)

			token, err := s.Sign(payload)
			require.NoError(t, err)

			// Round-trip through JSON, as a client fetching the JWKS would.
			published, err := json.Marshal(s.KeySet())
			require.NoError(t, err)
			set, err := jwk.Parse(published)
			require.NoError(t, err)

			// WithKeySet requires the token "kid" to match a published key.
			decoded, err := jwt.Parse(token, jwt.WithKeySet(set))
			require.NoError(t, err)

			sub, _ := decoded.Subject()
			assert.Equal(t, "john-doe", sub)

			name, err := jwt.Get[string](decoded, "name")
			require.NoError(t, err)
			assert.Equal(t, "John Doe", name)
		})
	}
}
