package keys

import (
	"crypto"
	"crypto/elliptic"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

type family interface {
	generate(opts GenerateOptions) (crypto.Signer, error)
	validate(key any) (crypto.Signer, error)
}

func lookup(alg jwa.SignatureAlgorithm) (family, error) {
	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(), jwa.PS256(), jwa.PS384(), jwa.PS512():
		return rsaFamily{}, nil
	case jwa.ES256():
		return ecdsaFamily{elliptic.P256()}, nil
	case jwa.ES384():
		return ecdsaFamily{elliptic.P384()}, nil
	case jwa.ES512():
		return ecdsaFamily{elliptic.P521()}, nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}
