package keys

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

type rsaFamily struct{}

func (rsaFamily) generate(opts GenerateOptions) (crypto.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, opts.RSAKeySize)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}

	return key, nil
}

func (rsaFamily) validate(key any) (crypto.Signer, error) {
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: expected RSA private key", ErrWrongKeyType)
	}

	return rsaKey, nil
}
