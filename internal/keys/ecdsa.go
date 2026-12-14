package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
)

type ecdsaFamily struct {
	curve elliptic.Curve
}

func (f ecdsaFamily) generate(GenerateOptions) (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(f.curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
	}

	return key, nil
}

func (f ecdsaFamily) validate(key any) (crypto.Signer, error) {
	ecdsaKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: expected ECDSA private key", ErrWrongKeyType)
	}

	if ecdsaKey.Curve != f.curve {
		return nil, fmt.Errorf("%w: expected %s curve", ErrWrongKeyType, f.curve.Params().Name)
	}

	return ecdsaKey, nil
}
