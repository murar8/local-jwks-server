package keys_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/keys"
)

func rsaAlgs() []jwa.SignatureAlgorithm {
	return []jwa.SignatureAlgorithm{
		jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
	}
}

type ecdsaCase struct {
	alg   jwa.SignatureAlgorithm
	curve elliptic.Curve
	file  string
}

func ecdsaCases() []ecdsaCase {
	return []ecdsaCase{
		{jwa.ES256(), elliptic.P256(), "ec-p256.pem"},
		{jwa.ES384(), elliptic.P384(), "ec-p384.pem"},
		{jwa.ES512(), elliptic.P521(), "ec-p521.pem"},
	}
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)

	return data
}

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

func TestParse(t *testing.T) {
	t.Parallel()

	for _, alg := range rsaAlgs() {
		t.Run(fmt.Sprintf("parses a %s key", alg), func(t *testing.T) {
			t.Parallel()

			key, err := keys.Parse(readTestdata(t, "rsa-512.pem"), alg)
			require.NoError(t, err)
			assert.IsType(t, &rsa.PrivateKey{}, key)
		})
	}

	for _, tt := range ecdsaCases() {
		t.Run(fmt.Sprintf("parses a %s key", tt.alg), func(t *testing.T) {
			t.Parallel()

			key, err := keys.Parse(readTestdata(t, tt.file), tt.alg)
			require.NoError(t, err)

			ecdsaKey, ok := key.(*ecdsa.PrivateKey)
			require.True(t, ok)
			assert.Equal(t, tt.curve, ecdsaKey.Curve)
		})
	}

	t.Run("parses a PKCS#8 key", func(t *testing.T) {
		t.Parallel()

		// rsa-512-pkcs8.pem is `openssl pkcs8 -topk8 -nocrypt` of rsa-512.pem, so both must yield the same key.
		want, err := keys.Parse(readTestdata(t, "rsa-512.pem"), jwa.RS256())
		require.NoError(t, err)

		got, err := keys.Parse(readTestdata(t, "rsa-512-pkcs8.pem"), jwa.RS256())
		require.NoError(t, err)

		assert.Equal(t, want, got)
	})

	t.Run("returns an error for unsupported algorithms", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Parse(readTestdata(t, "rsa-512.pem"), jwa.HS256())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrUnsupportedAlgorithm)
		assert.EqualError(t, err, "unsupported algorithm: HS256")
	})

	t.Run("returns an error for invalid PEM", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Parse([]byte("invalid"), jwa.RS256())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrInvalidPEM)
	})

	t.Run("returns an error for mislabelled PEM", func(t *testing.T) {
		t.Parallel()

		raw := bytes.ReplaceAll(readTestdata(t, "rsa-512.pem"), []byte("RSA PRIVATE KEY"), []byte("PRIVATE KEY"))
		key, err := keys.Parse(raw, jwa.RS256())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrInvalidPEM)
	})

	t.Run("skips non private key blocks", func(t *testing.T) {
		t.Parallel()

		// As output by `openssl ecparam -genkey`.
		raw := slices.Concat(
			readTestdata(t, "ec-p256-params.pem"),
			readTestdata(t, "ec-p256-public.pem"),
			readTestdata(t, "ec-p256.pem"),
		)
		key, err := keys.Parse(raw, jwa.ES256())
		require.NoError(t, err)
		assert.IsType(t, &ecdsa.PrivateKey{}, key)
	})

	t.Run("returns an error for public key PEM", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Parse(readTestdata(t, "ec-p256-public.pem"), jwa.ES256())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrInvalidPEM)
	})

	t.Run("returns an error for non-RSA key with RSA algorithm", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Parse(readTestdata(t, "ec-p256.pem"), jwa.RS256())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrWrongKeyType)
		assert.EqualError(t, err, "wrong key type: expected RSA private key")
	})

	t.Run("returns an error for non-ECDSA key with ECDSA algorithm", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Parse(readTestdata(t, "rsa-512.pem"), jwa.ES256())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrWrongKeyType)
		assert.EqualError(t, err, "wrong key type: expected ECDSA private key")
	})

	t.Run("returns an error for ECDSA key with wrong curve", func(t *testing.T) {
		t.Parallel()

		key, err := keys.Parse(readTestdata(t, "ec-p256.pem"), jwa.ES384())
		assert.Nil(t, key)
		require.ErrorIs(t, err, keys.ErrWrongKeyType)
		assert.EqualError(t, err, "wrong key type: expected P-384 curve")
	})
}
