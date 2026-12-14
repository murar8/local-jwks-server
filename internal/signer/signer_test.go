package signer_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/signer"
)

func newSigner(t *testing.T, opts signer.Options) (*rsa.PrivateKey, *signer.Signer) {
	t.Helper()

	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s, err := signer.New(raw, opts)
	require.NoError(t, err)

	return raw, s
}

func TestKeySet(t *testing.T) {
	t.Parallel()

	t.Run("returns a JWK key set", func(t *testing.T) {
		t.Parallel()

		opts := signer.Options{Alg: jwa.RS256()}
		_, s := newSigner(t, opts)
		set := s.KeySet()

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

	t.Run("sets key_ops instead of use when key_ops is configured", func(t *testing.T) {
		t.Parallel()

		opts := signer.Options{Alg: jwa.RS256(), KeyOps: jwk.KeyOperationList{"sign", "verify"}}
		_, s := newSigner(t, opts)
		key, ok := s.KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyUsageKey))

		ops, _ := key.KeyOps()
		assert.Equal(t, opts.KeyOps, ops)
	})

	t.Run("sets use instead of key_ops when key_ops is not configured", func(t *testing.T) {
		t.Parallel()

		_, s := newSigner(t, signer.Options{Alg: jwa.RS256()})
		key, ok := s.KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyOpsKey))

		use, _ := key.KeyUsage()
		assert.Equal(t, "sig", use)
	})
}

func TestSign(t *testing.T) {
	t.Parallel()

	t.Run("returns a signed JWT token", func(t *testing.T) {
		t.Parallel()

		opts := signer.Options{Alg: jwa.RS256()}
		raw, s := newSigner(t, opts)
		payload, err := jwt.NewBuilder().Subject("john-doe").Claim("name", "John Doe").Build()
		require.NoError(t, err)

		token, err := s.Sign(payload)
		require.NoError(t, err)

		decoded, err := jwt.Parse(token, jwt.WithKey(opts.Alg, raw))
		require.NoError(t, err)

		sub, _ := decoded.Subject()
		assert.Equal(t, "john-doe", sub)

		name, err := jwt.Get[string](decoded, "name")
		require.NoError(t, err)
		assert.Equal(t, "John Doe", name)
	})

	t.Run("flattens audience when enabled", func(t *testing.T) {
		t.Parallel()

		_, s := newSigner(t, signer.Options{Alg: jwa.RS256(), FlattenAudience: true})
		payload, err := jwt.NewBuilder().Audience([]string{"single-audience"}).Build()
		require.NoError(t, err)

		tokenBytes, err := s.Sign(payload)
		require.NoError(t, err)

		msg, err := jws.Parse(tokenBytes)
		require.NoError(t, err)

		// Unmarshalling fails unless "aud" is a string, not an array
		var claims struct {
			Aud string `json:"aud"`
		}
		require.NoError(t, json.Unmarshal(msg.Payload(), &claims), "audience should be flattened to a string")
		assert.Equal(t, "single-audience", claims.Aud)
	})
}

func TestLegacyRSAKeys(t *testing.T) {
	t.Parallel()

	for _, bits := range []int{1024, 2047} {
		raw, err := rsa.GenerateKey(rand.Reader, bits)
		require.NoError(t, err)

		_, err = signer.New(raw, signer.Options{Alg: jwa.RS256()})
		require.NoError(t, err, "%d-bit key", bits)
	}
}
