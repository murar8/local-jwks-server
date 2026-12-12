package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

// ErrUnsupportedGenAlgorithm is returned when the algorithm is not supported
// for key generation.
var ErrUnsupportedGenAlgorithm = errors.New("unsupported algorithm for key generation")

// GeneratePrivateKey generates an RSA or ECDSA key based on the provided algorithm.
func GeneratePrivateKey(alg jwa.SignatureAlgorithm, keySize int) (crypto.Signer, error) {
	if isRSA(alg) {
		key, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			return nil, err
		}

		return key, nil
	}

	curve, ok := ecdsaCurve(alg)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedGenAlgorithm, alg)
	}

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}

	return key, nil
}
