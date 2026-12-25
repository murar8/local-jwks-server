package keys_test

import (
	"crypto/elliptic"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

func rsaAlgs() []jwa.SignatureAlgorithm {
	return []jwa.SignatureAlgorithm{
		jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
	}
}

type ecdsaCase struct {
	alg   jwa.SignatureAlgorithm
	curve elliptic.Curve
	file  string
}

func ecdsaCases() []ecdsaCase {
	return []ecdsaCase{
		{jwa.ES256(), elliptic.P256(), "ec-p256.pem"},
		{jwa.ES384(), elliptic.P384(), "ec-p384.pem"},
		{jwa.ES512(), elliptic.P521(), "ec-p521.pem"},
	}
}
