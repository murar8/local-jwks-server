package token

import (
	"crypto/elliptic"
	"errors"
	"slices"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

// ErrUnsupportedAlgorithm is returned when the algorithm is neither RSA nor ECDSA.
var ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")

func isRSA(alg jwa.SignatureAlgorithm) bool {
	return slices.Contains([]jwa.SignatureAlgorithm{
		jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
	}, alg)
}

func ecdsaCurve(alg jwa.SignatureAlgorithm) (elliptic.Curve, bool) {
	curve, ok := map[jwa.SignatureAlgorithm]elliptic.Curve{
		jwa.ES256(): elliptic.P256(),
		jwa.ES384(): elliptic.P384(),
		jwa.ES512(): elliptic.P521(),
	}[alg]

	return curve, ok
}
