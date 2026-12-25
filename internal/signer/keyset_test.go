package signer_test

import (
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/signer"
)

func TestKeySet(t *testing.T) {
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

	t.Run("sets key_ops instead of use when key_ops is configured", func(t *testing.T) {
		t.Parallel()

		opts := signer.Options{Alg: jwa.RS256(), KeyOps: jwk.KeyOperationList{"sign", "verify"}}
		key, ok := newSigner(t, opts).KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyUsageKey))

		ops, _ := key.KeyOps()
		assert.Equal(t, opts.KeyOps, ops)
	})

	t.Run("sets use instead of key_ops when key_ops is not configured", func(t *testing.T) {
		t.Parallel()

		key, ok := newSigner(t, signer.Options{Alg: jwa.RS256()}).KeySet().Key(0)
		require.True(t, ok)

		assert.False(t, key.Has(jwk.KeyOpsKey))

		use, _ := key.KeyUsage()
		assert.Equal(t, "sig", use)
	})
}
