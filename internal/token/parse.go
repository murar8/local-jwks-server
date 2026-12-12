package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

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

// ParsePrivateKey parses the first "*PRIVATE KEY" PEM block, skipping others like tls.X509KeyPair.
// The block type must match the encoding: "RSA PRIVATE KEY", "EC PRIVATE KEY" or "PRIVATE KEY".
func ParsePrivateKey(data []byte, alg jwa.SignatureAlgorithm) (crypto.Signer, error) {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}

		key, err := jwkbb.DecodeX509(block)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPEM, err)
		}

		return validateKey(key, alg)
	}

	return nil, fmt.Errorf("%w: no private key block", ErrInvalidPEM)
}

func validateKey(key any, alg jwa.SignatureAlgorithm) (crypto.Signer, error) {
	if isRSA(alg) {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected RSA private key", ErrWrongKeyType)
		}

		return rsaKey, nil
	}

	curve, ok := ecdsaCurve(alg)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedParseAlgorithm, alg)
	}

	ecdsaKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: expected ECDSA private key", ErrWrongKeyType)
	}

	if ecdsaKey.Curve != curve {
		return nil, fmt.Errorf("%w: expected %s curve", ErrWrongKeyType, alg)
	}

	return ecdsaKey, nil
}
