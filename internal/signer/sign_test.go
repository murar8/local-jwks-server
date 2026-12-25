package signer_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/signer"
)

func newECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()

	raw, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	return raw
}

func TestSign(t *testing.T) {
	t.Parallel()

	t.Run("signs tokens verifiable with the published key set", func(t *testing.T) {
		t.Parallel()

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
			t.Run(tt.alg.String(), func(t *testing.T) {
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

	t.Run("fails when the algorithm does not match the key", func(t *testing.T) {
		t.Parallel()

		s, err := signer.New(newECDSAKey(t, elliptic.P256()), signer.Options{Alg: jwa.RS256()})
		require.NoError(t, err)

		_, err = s.Sign(jwt.New())
		require.ErrorContains(t, err, "failed to sign token")
	})
}
