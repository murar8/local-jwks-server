package token

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

var (
	// ErrInvalidKeyOps is returned when a key operation is not defined by RFC 7517.
	ErrInvalidKeyOps = errors.New("invalid key operations")

	// ErrUnusableKey is returned when a key is not supported by jwx or cannot sign with the
	// configured algorithm.
	ErrUnusableKey = errors.New("unusable key")
)

// Defer to the 1024-bit RSA floor of crypto/rsa instead of the 2048-bit one of jwx.
//
//nolint:gochecknoinits // jwk.Import takes no options, so the floor is global.
func init() {
	if err := jwk.Settings(jwk.WithMinRSAModulusBits(0)); err != nil {
		panic(fmt.Errorf("token: relax RSA key size floor: %w", err))
	}
}

// Options configures the published key and the tokens signed with it.
type Options struct {
	Alg jwa.SignatureAlgorithm
	// KeyOps replaces "use" in the published key when set.
	KeyOps          []jwk.KeyOperation
	FlattenAudience bool
}

// KeyGenOptions holds key generation parameters. Each algorithm reads only its own fields.
type KeyGenOptions struct {
	RSABits int
}

type Service struct {
	key             jwk.Key
	set             jwk.Set
	alg             jwa.SignatureAlgorithm
	flattenAudience bool
}

// FromRandomKey builds a Service around a random key.
func FromRandomKey(opts Options, gen KeyGenOptions) (*Service, error) {
	spec, err := specFor(opts.Alg)
	if err != nil {
		return nil, err
	}

	raw, err := spec.generate(gen)
	if err != nil {
		return nil, err
	}

	return newService(raw, opts)
}

// FromPEM builds a Service around the private key in data, which must match opts.Alg.
func FromPEM(opts Options, data []byte) (*Service, error) {
	spec, err := specFor(opts.Alg)
	if err != nil {
		return nil, err
	}

	raw, err := parsePrivateKey(data, spec)
	if err != nil {
		return nil, err
	}

	return newService(raw, opts)
}

func newService(raw crypto.Signer, opts Options) (*Service, error) {
	// Fails for keys jwx does not support, such as multi-prime RSA keys.
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}

	if err = key.Set(jwk.AlgorithmKey, opts.Alg); err != nil {
		return nil, fmt.Errorf("failed to set key algorithm: %w", err)
	}

	// RFC 7517 4.3: "use" and "key_ops" SHOULD NOT be combined.
	if len(opts.KeyOps) > 0 {
		if err = key.Set(jwk.KeyOpsKey, opts.KeyOps); err != nil {
			return nil, fmt.Errorf("%w %q: %w", ErrInvalidKeyOps, opts.KeyOps, err)
		}
	} else if err = key.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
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

	s := &Service{key: key, set: set, alg: opts.Alg, flattenAudience: opts.FlattenAudience}

	// Fail at startup rather than on every request.
	if _, err = s.SignToken(jwt.New()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}

	return s, nil
}

func (s *Service) KeySet() jwk.Set {
	return s.set
}

func (s *Service) SignToken(t jwt.Token) ([]byte, error) {
	if s.flattenAudience {
		var err error
		if t, err = t.Clone(); err != nil {
			return nil, fmt.Errorf("failed to clone token: %w", err)
		}

		t.Options().Enable(jwt.FlattenAudience)
	}

	signed, err := jwt.Sign(t, jwt.WithKey(s.alg, s.key))
	if err != nil {
		return nil, fmt.Errorf("failed to sign token: %w", err)
	}

	return signed, nil
}
