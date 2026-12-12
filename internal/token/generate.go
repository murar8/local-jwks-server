package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

// GeneratePrivateKey generates an RSA or ECDSA key based on the provided algorithm.
func GeneratePrivateKey(alg jwa.SignatureAlgorithm, keySize int) (crypto.Signer, error) {
	if isRSA(alg) {
		key, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			return nil, fmt.Errorf("failed to generate RSA key: %w", err)
		}

		return key, nil
	}

	curve, ok := ecdsaCurve(alg)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
	}

	return key, nil
}
