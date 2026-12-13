package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

// ErrUnsupportedAlgorithm is returned when the algorithm is neither RSA nor ECDSA.
var ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")

// keySpec describes the kind of private key a signature algorithm requires.
// Implemented only by rsaSpec and ecSpec.
type keySpec interface {
	generate(KeyGenOptions) (crypto.Signer, error)
	validate(key any) (crypto.Signer, error)
}

type rsaSpec struct{}

type ecSpec struct{ curve elliptic.Curve }

func specFor(alg jwa.SignatureAlgorithm) (keySpec, error) {
	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(), jwa.PS256(), jwa.PS384(), jwa.PS512():
		return rsaSpec{}, nil
	case jwa.ES256():
		return ecSpec{elliptic.P256()}, nil
	case jwa.ES384():
		return ecSpec{elliptic.P384()}, nil
	case jwa.ES512():
		return ecSpec{elliptic.P521()}, nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

func (rsaSpec) generate(o KeyGenOptions) (crypto.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, o.RSABits)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}

	return key, nil
}

func (rsaSpec) validate(key any) (crypto.Signer, error) {
	k, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: expected RSA private key", ErrWrongKeyType)
	}

	return k, nil
}

func (s ecSpec) generate(KeyGenOptions) (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(s.curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
	}

	return key, nil
}

func (s ecSpec) validate(key any) (crypto.Signer, error) {
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: expected ECDSA private key", ErrWrongKeyType)
	}

	if k.Curve != s.curve {
		return nil, fmt.Errorf("%w: expected %s curve", ErrWrongKeyType, s.curve.Params().Name)
	}

	return k, nil
}
