package token

import (
	"crypto/elliptic"
	"errors"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

// ErrUnsupportedCurve is returned when the algorithm does not have a matching
// elliptic curve.
var ErrUnsupportedCurve = errors.New("could not convert algorithm to elliptic curve")

func isRSA(alg jwa.SignatureAlgorithm) bool {
	return slices.Contains([]jwa.SignatureAlgorithm{
		jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
	}, alg)
}

// AlgorithmToECDSACurve retrieves the elliptic curve for the provided
// algorithm.
func AlgorithmToECDSACurve(alg jwa.SignatureAlgorithm) (elliptic.Curve, error) {
	curve, ok := map[jwa.SignatureAlgorithm]elliptic.Curve{
		jwa.ES256(): elliptic.P256(),
		jwa.ES384(): elliptic.P384(),
		jwa.ES512(): elliptic.P521(),
	}[alg]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedCurve, alg)
	}

	return curve, nil
}
