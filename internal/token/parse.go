package token

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk/jwkbb"
)

var (
	// ErrInvalidPEM is returned when the PEM file is invalid.
	ErrInvalidPEM = errors.New("invalid PEM")

	// ErrWrongKeyType is returned when the key type does not match the
	// configured algorithm.
	ErrWrongKeyType = errors.New("wrong key type")

	// ErrUnsupportedParseAlgorithm is returned when the algorithm is not
	// supported for key parsing.
	ErrUnsupportedParseAlgorithm = errors.New("unsupported algorithm for key parsing")
)

// ParsePrivateKey parses a private key from PEM format. The block type must
// match the encoding: "RSA PRIVATE KEY", "EC PRIVATE KEY" or "PRIVATE KEY".
func ParsePrivateKey(data []byte, alg jwa.SignatureAlgorithm) (interface{}, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, ErrInvalidPEM
	}

	key, err := jwkbb.DecodeX509(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPEM, err)
	}

	if err = validateKey(key, alg); err != nil {
		return nil, err
	}

	return key, nil
}

func validateKey(key interface{}, alg jwa.SignatureAlgorithm) error {
	if isRSA(alg) {
		if _, ok := key.(*rsa.PrivateKey); !ok {
			return fmt.Errorf("%w: expected RSA private key", ErrWrongKeyType)
		}

		return nil
	}

	curve, err := AlgorithmToECDSACurve(alg)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUnsupportedParseAlgorithm, alg)
	}

	ecdsaKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("%w: expected ECDSA private key", ErrWrongKeyType)
	}

	if ecdsaKey.Curve != curve {
		return fmt.Errorf("%w: expected %s curve", ErrWrongKeyType, alg)
	}

	return nil
}
