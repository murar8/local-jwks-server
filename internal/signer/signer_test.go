package signer_test

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/signer"
)

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return raw
}

func newSigner(t *testing.T, opts signer.Options) *signer.Signer {
	t.Helper()

	s, err := signer.New(newRSAKey(t), opts)
	require.NoError(t, err)

	return s
}
