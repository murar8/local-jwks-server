package token_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/murar8/local-jwks-server/internal/config"
	"github.com/murar8/local-jwks-server/internal/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newService(t *testing.T, cfg *config.JWK) (*rsa.PrivateKey, *token.Service) {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ts, err := token.FromRawKey(raw, cfg)
	require.NoError(t, err)
	return raw, ts
}

func TestFromRawKey(t *testing.T) {
	t.Parallel()

	t.Run("creates a new token service", func(t *testing.T) {
		t.Parallel()

		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		ts, err := token.FromRawKey(key, &config.JWK{Alg: jwa.RS256()})

		require.NoError(t, err)
		assert.NotNil(t, ts)
	})
}

func TestKeySet(t *testing.T) {
	t.Parallel()

	t.Run("returns a JWK key set", func(t *testing.T) {
		t.Parallel()

		cfg := &config.JWK{Alg: jwa.RS256()}
		_, ts := newService(t, cfg)
		set := ts.KeySet()

		assert.Equal(t, 1, set.Len())

		key, ok := set.Key(0)
		require.True(t, ok)

		_, ok = key.KeyID()
		assert.True(t, ok)

		alg, _ := key.Algorithm()
		assert.Equal(t, cfg.Alg, alg)

		private, err := jwk.IsPrivateKey(key)
		require.NoError(t, err)
		assert.False(t, private)
	})

	t.Run("sets key_ops instead of use when key_ops is configured", func(t *testing.T) {
		t.Parallel()

		cfg := &config.JWK{Alg: jwa.RS256(), KeyOps: jwk.KeyOperationList{"sign", "verify"}}
		_, ts := newService(t, cfg)
		key, ok := ts.KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyUsageKey))

		ops, _ := key.KeyOps()
		assert.Equal(t, cfg.KeyOps, ops)
	})

	t.Run("sets use instead of key_ops when key_ops is not configured", func(t *testing.T) {
		t.Parallel()

		_, ts := newService(t, &config.JWK{Alg: jwa.RS256()})
		key, ok := ts.KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyOpsKey))

		use, _ := key.KeyUsage()
		assert.Equal(t, "sig", use)
	})
}

func TestSignToken(t *testing.T) {
	t.Parallel()

	t.Run("returns a signed JWT token", func(t *testing.T) {
		t.Parallel()

		cfg := &config.JWK{Alg: jwa.RS256()}
		raw, ts := newService(t, cfg)
		payload, err := jwt.NewBuilder().Subject("john-doe").Claim("name", "John Doe").Build()
		require.NoError(t, err)

		token, err := ts.SignToken(payload)
		require.NoError(t, err)

		decoded, err := jwt.Parse(token, jwt.WithKey(cfg.Alg, raw))
		require.NoError(t, err)

		sub, _ := decoded.Subject()
		assert.Equal(t, "john-doe", sub)

		name, err := jwt.Get[string](decoded, "name")
		require.NoError(t, err)
		assert.Equal(t, "John Doe", name)
	})

	t.Run("flattens audience when enabled", func(t *testing.T) {
		t.Parallel()

		_, ts := newService(t, &config.JWK{Alg: jwa.RS256(), FlattenAudience: true})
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
	})
}
