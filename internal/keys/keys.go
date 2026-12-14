package keys

import (
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk/jwkbb"
)

var (
	// ErrUnsupportedAlgorithm is returned when no family handles the algorithm.
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")

	// ErrWrongKeyType is returned when the key type does not match the
	// configured algorithm.
	ErrWrongKeyType = errors.New("wrong key type")

	// ErrInvalidPEM is returned when the PEM file is invalid.
	ErrInvalidPEM = errors.New("invalid PEM")
)

// GenerateOptions holds per-family generation parameters; families ignore fields they do not use.
type GenerateOptions struct {
	RSAKeySize int
}

// Generate generates a key for the provided algorithm.
func Generate(alg jwa.SignatureAlgorithm, opts GenerateOptions) (crypto.Signer, error) {
	f, err := lookup(alg)
	if err != nil {
		return nil, err
	}

	return f.generate(opts)
}

// Parse parses the first "*PRIVATE KEY" PEM block, skipping others like tls.X509KeyPair.
// The block type must match the encoding: "RSA PRIVATE KEY", "EC PRIVATE KEY" or "PRIVATE KEY".
func Parse(data []byte, alg jwa.SignatureAlgorithm) (crypto.Signer, error) {
	f, err := lookup(alg)
	if err != nil {
		return nil, err
	}

	block := privateKeyBlock(data)
	if block == nil {
		return nil, fmt.Errorf("%w: no private key block", ErrInvalidPEM)
	}

	key, err := jwkbb.DecodeX509(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPEM, err)
	}

	return f.validate(key)
}

func privateKeyBlock(data []byte) *pem.Block {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return block
		}
	}

	return nil
}
