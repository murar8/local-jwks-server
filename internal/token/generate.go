package token

import (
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
func GeneratePrivateKey(alg jwa.SignatureAlgorithm, keySize int) (interface{}, error) {
	if isRSA(alg) {
		return rsa.GenerateKey(rand.Reader, keySize)
	}

	curve, err := AlgorithmToECDSACurve(alg)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedGenAlgorithm, alg)
	}

	return ecdsa.GenerateKey(curve, rand.Reader)
}
