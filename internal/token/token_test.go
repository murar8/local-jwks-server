package token_test

import (
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/token"
)

func newService(t *testing.T, opts token.Options) *token.Service {
	t.Helper()

	ts, err := token.FromRandomKey(opts, token.KeyGenOptions{RSABits: 2048})
	require.NoError(t, err)

	return ts
}

// publicKey returns the raw public key published by ts.
func publicKey(t *testing.T, ts *token.Service) any {
	t.Helper()

	key, ok := ts.KeySet().Key(0)
	require.True(t, ok)

	raw, err := jwk.Export[any](key)
	require.NoError(t, err)

	return raw
}

func TestKeySet(t *testing.T) {
	t.Parallel()

	t.Run("returns a JWK key set", func(t *testing.T) {
		t.Parallel()

		opts := token.Options{Alg: jwa.RS256()}
		ts := newService(t, opts)
		set := ts.KeySet()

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

		opts := token.Options{Alg: jwa.RS256(), KeyOps: []jwk.KeyOperation{"sign", "verify"}}
		ts := newService(t, opts)
		key, ok := ts.KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyUsageKey))

		ops, _ := key.KeyOps()
		assert.Equal(t, jwk.KeyOperationList{"sign", "verify"}, ops)
	})

	t.Run("sets use instead of key_ops when key_ops is not configured", func(t *testing.T) {
		t.Parallel()

		ts := newService(t, token.Options{Alg: jwa.RS256()})
		key, ok := ts.KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyOpsKey))

		use, _ := key.KeyUsage()
		assert.Equal(t, "sig", use)
	})

	for _, tt := range []struct {
		ops  []jwk.KeyOperation
		want string
	}{
		{[]jwk.KeyOperation{"bogus"}, `["bogus"]`},
		{[]jwk.KeyOperation{"sign", ""}, `["sign" ""]`},
	} {
		t.Run("returns an error for invalid key_ops "+tt.want, func(t *testing.T) {
			t.Parallel()

			ts, err := token.FromRandomKey(token.Options{Alg: jwa.ES256(), KeyOps: tt.ops}, token.KeyGenOptions{})
			assert.Nil(t, ts)
			require.ErrorIs(t, err, token.ErrInvalidKeyOps)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestSignToken(t *testing.T) {
	t.Parallel()

	t.Run("returns a signed JWT token", func(t *testing.T) {
		t.Parallel()

		opts := token.Options{Alg: jwa.RS256()}
		ts := newService(t, opts)
		payload, err := jwt.NewBuilder().Subject("john-doe").Claim("name", "John Doe").Build()
		require.NoError(t, err)

		token, err := ts.SignToken(payload)
		require.NoError(t, err)

		decoded, err := jwt.Parse(token, jwt.WithKeySet(ts.KeySet()))
		require.NoError(t, err)

		sub, _ := decoded.Subject()
		assert.Equal(t, "john-doe", sub)

		name, err := jwt.Get[string](decoded, "name")
		require.NoError(t, err)
		assert.Equal(t, "John Doe", name)
	})

	t.Run("flattens audience when enabled", func(t *testing.T) {
		t.Parallel()

		ts := newService(t, token.Options{Alg: jwa.RS256(), FlattenAudience: true})
		payload, err := jwt.NewBuilder().Audience([]string{"single-audience"}).Build()
		require.NoError(t, err)

		tokenBytes, err := ts.SignToken(payload)
		require.NoError(t, err)

		msg, err := jws.Parse(tokenBytes)
		require.NoError(t, err)

		// Unmarshalling fails unless "aud" is a string, not an array
		var claims struct {
			Aud string `json:"aud"`
		}
		require.NoError(t, json.Unmarshal(msg.Payload(), &claims), "audience should be flattened to a string")
		assert.Equal(t, "single-audience", claims.Aud)
		assert.False(t, payload.Options().IsEnabled(jwt.FlattenAudience), "input token should be unchanged")
	})
}
