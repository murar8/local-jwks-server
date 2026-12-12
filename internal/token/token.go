package token

import (
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/murar8/local-jwks-server/internal/config"
)

type Service interface {
	GetKeySet() jwk.Set
	SignToken(payload map[string]interface{}) ([]byte, error)
}

type service struct {
	key             jwk.Key
	set             jwk.Set
	alg             jwa.SignatureAlgorithm
	flattenAudience bool
}

func FromRawKey(raw interface{}, cfg *config.JWK) (Service, error) {
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key: %w", err)
	}

	fields := map[string]interface{}{jwk.KeyUsageKey: "sig", jwk.AlgorithmKey: cfg.Alg}
	if len(cfg.KeyOps) > 0 {
		fields[jwk.KeyOpsKey] = cfg.KeyOps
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

	return &service{key: key, set: set, alg: cfg.Alg, flattenAudience: cfg.FlattenAudience}, nil
}

func (s *service) GetKeySet() jwk.Set {
	return s.set
}

func (s *service) SignToken(payload map[string]interface{}) ([]byte, error) {
	t := jwt.New()

	for k, v := range payload {
		err := t.Set(k, v)
		if err != nil {
			return nil, fmt.Errorf("failed to set payload: %w", err)
		}
	}

	if s.flattenAudience {
		t.Options().Enable(jwt.FlattenAudience)
	}

	jwt, err := jwt.Sign(t, jwt.WithKey(s.alg, s.key))
	if err != nil {
		return nil, fmt.Errorf("failed to sign token: %w", err)
	}

	return jwt, nil
}
