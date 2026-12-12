package token

import (
	"crypto"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/murar8/local-jwks-server/internal/config"
)

type Service struct {
	key             jwk.Key
	set             jwk.Set
	alg             jwa.SignatureAlgorithm
	flattenAudience bool
}

func FromRawKey(raw crypto.Signer, cfg *config.JWK) (*Service, error) {
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key: %w", err)
	}

	fields := map[string]any{jwk.AlgorithmKey: cfg.Alg}
	// RFC 7517 4.3: "use" and "key_ops" SHOULD NOT be combined.
	if len(cfg.KeyOps) > 0 {
		fields[jwk.KeyOpsKey] = cfg.KeyOps
	} else {
		fields[jwk.KeyUsageKey] = jwk.ForSignature
	}

	for k, v := range fields {
		if err = key.Set(k, v); err != nil {
			return nil, fmt.Errorf("failed to set key field: %w", err)
		}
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

	return &Service{key: key, set: set, alg: cfg.Alg, flattenAudience: cfg.FlattenAudience}, nil
}

func (s *Service) KeySet() jwk.Set {
	return s.set
}

func (s *Service) SignToken(t jwt.Token) ([]byte, error) {
	if s.flattenAudience {
		t.Options().Enable(jwt.FlattenAudience)
	}

	signed, err := jwt.Sign(t, jwt.WithKey(s.alg, s.key))
	if err != nil {
		return nil, fmt.Errorf("failed to sign token: %w", err)
	}

	return signed, nil
}
