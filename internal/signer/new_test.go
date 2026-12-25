package signer_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/signer"
)

// unsupportedKey is a [crypto.Signer] that jwx cannot import.
type unsupportedKey struct{}

func (unsupportedKey) Public() crypto.PublicKey { return nil }

func (unsupportedKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.ErrUnsupported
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

	t.Run("rejects a missing algorithm", func(t *testing.T) {
		t.Parallel()

		_, err := signer.New(newRSAKey(t), signer.Options{})
		require.ErrorContains(t, err, "failed to set key algorithm")
	})
}
