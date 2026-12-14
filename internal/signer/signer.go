package signer

import (
	"crypto"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// init lifts the 2048-bit RSA floor jwx v4 enforces on import, process-wide.
// crypto/rsa still rejects keys under 1024 bits.
//
//nolint:gochecknoinits // jwx only exposes this as a global setting.
func init() {
	if err := jwk.Settings(jwk.WithMinRSAModulusBits(0)); err != nil {
		panic(fmt.Errorf("failed to relax RSA key size floor: %w", err))
	}
}

// Options configures the published key and the signed tokens.
type Options struct {
	// Alg is the signature algorithm, also published as the key's "alg".
	Alg jwa.SignatureAlgorithm
	// KeyOps is published as "key_ops"; when empty, "use" is set to "sig" instead.
	KeyOps jwk.KeyOperationList
	// FlattenAudience serializes a single-value "aud" claim as a string.
	FlattenAudience bool
}

type Signer struct {
	key             jwk.Key
	set             jwk.Set
	alg             jwa.SignatureAlgorithm
	flattenAudience bool
}

func New(raw crypto.Signer, opts Options) (*Signer, error) {
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key: %w", err)
	}

	if err = key.Set(jwk.AlgorithmKey, opts.Alg); err != nil {
		return nil, fmt.Errorf("failed to set key algorithm: %w", err)
	}

	// RFC 7517 4.3: "use" and "key_ops" SHOULD NOT be combined.
	if len(opts.KeyOps) > 0 {
		err = key.Set(jwk.KeyOpsKey, opts.KeyOps)
	} else {
		err = key.Set(jwk.KeyUsageKey, jwk.ForSignature)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to set key usage: %w", err)
	}

	if err = jwk.AssignKeyID(key); err != nil {
		return nil, fmt.Errorf("failed to assign key ID: %w", err)
	}

	pk, err := key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get public key: %w", err)
	}

	set := jwk.NewSet()
	if err = set.AddKey(pk); err != nil {
		return nil, fmt.Errorf("failed to add key to set: %w", err)
	}

	return &Signer{key: key, set: set, alg: opts.Alg, flattenAudience: opts.FlattenAudience}, nil
}

func (s *Signer) KeySet() jwk.Set {
	return s.set
}

func (s *Signer) Sign(t jwt.Token) ([]byte, error) {
	if s.flattenAudience {
		t.Options().Enable(jwt.FlattenAudience)
	}

	signed, err := jwt.Sign(t, jwt.WithKey(s.alg, s.key))
	if err != nil {
		return nil, fmt.Errorf("failed to sign token: %w", err)
	}

	return signed, nil
}
