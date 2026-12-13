package token

import (
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwk/jwkbb"
)

var (
	// ErrInvalidPEM is returned when the PEM file is invalid.
	ErrInvalidPEM = errors.New("invalid PEM")

	// ErrWrongKeyType is returned when the key type does not match the
	// configured algorithm.
	ErrWrongKeyType = errors.New("wrong key type")
)

// parsePrivateKey parses the first "*PRIVATE KEY" PEM block, skipping others like tls.X509KeyPair.
// The block type must match the encoding: "RSA PRIVATE KEY", "EC PRIVATE KEY" or "PRIVATE KEY".
func parsePrivateKey(data []byte, spec keySpec) (crypto.Signer, error) {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}

		key, err := jwkbb.DecodeX509(block)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPEM, err)
		}

		return spec.validate(key)
	}

	return nil, fmt.Errorf("%w: no private key block", ErrInvalidPEM)
}
