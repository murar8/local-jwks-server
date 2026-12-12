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

func TestFromRawKey(t *testing.T) {
	t.Parallel()

	t.Run("creates a new token service", func(t *testing.T) {
		t.Parallel()

		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		ts, err := token.FromRawKey(key, &config.JWK{Alg: jwa.RS256()})

		require.NoError(t, err)
		assert.NotNil(t, ts)
	})
}

func TestKeySet(t *testing.T) {
	t.Parallel()

	t.Run("returns a JWK key set", func(t *testing.T) {
		t.Parallel()

		raw, _ := rsa.GenerateKey(rand.Reader, 2048)
		cfg := &config.JWK{Alg: jwa.RS256(), KeyOps: []jwk.KeyOperation{"sign", "verify"}}
		ts, _ := token.FromRawKey(raw, cfg)
		set := ts.KeySet()

		assert.Equal(t, 1, set.Len())

		key, _ := set.Key(0)

		_, ok := key.KeyID()
		assert.True(t, ok)

		use, _ := key.KeyUsage()
		assert.Equal(t, "sig", use)

		alg, _ := key.Algorithm()
		assert.Equal(t, cfg.Alg, alg)

		ops, _ := key.KeyOps()
		assert.Equal(t, cfg.KeyOps, ops)

		private, err := jwk.IsPrivateKey(key)
		require.NoError(t, err)
		assert.False(t, private)
	})

	t.Run("omits key_ops when not configured", func(t *testing.T) {
		t.Parallel()

		raw, _ := rsa.GenerateKey(rand.Reader, 2048)
		ts, _ := token.FromRawKey(raw, &config.JWK{Alg: jwa.RS256()})
		key, _ := ts.KeySet().Key(0)

		assert.False(t, key.Has(jwk.KeyOpsKey))
	})
}

func TestSignToken(t *testing.T) {
	t.Parallel()

	t.Run("returns a signed JWT token", func(t *testing.T) {
		t.Parallel()

		raw, _ := rsa.GenerateKey(rand.Reader, 2048)
		cfg := &config.JWK{Alg: jwa.RS256()}
		ts, _ := token.FromRawKey(raw, cfg)
		payload, _ := jwt.NewBuilder().Subject("john-doe").Claim("name", "John Doe").Build()
		token, err := ts.SignToken(payload)
		decoded, _ := jwt.Parse(token, jwt.WithKey(cfg.Alg, raw))

		require.NoError(t, err)

		sub, _ := decoded.Subject()
		assert.Equal(t, "john-doe", sub)

		name, err := jwt.Get[string](decoded, "name")
		require.NoError(t, err)
		assert.Equal(t, "John Doe", name)
	})

	t.Run("flattens audience when enabled", func(t *testing.T) {
		t.Parallel()

		raw, _ := rsa.GenerateKey(rand.Reader, 2048)
		cfg := &config.JWK{Alg: jwa.RS256(), FlattenAudience: true}
		ts, _ := token.FromRawKey(raw, cfg)

		payload, _ := jwt.NewBuilder().Audience([]string{"single-audience"}).Build()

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
