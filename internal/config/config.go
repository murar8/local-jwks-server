package config

import (
	"fmt"
	"net"
	"reflect"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// DefaultKeyFile is read when JWK_KEY_FILE is unset.
const DefaultKeyFile = "/etc/local-jwks-server/key.pem"

type JWK struct {
	Alg             jwa.SignatureAlgorithm `env:"ALG,notEmpty"     envDefault:"RS256"`
	RsaKeySize      int                    `env:"RSA_KEY_SIZE"     envDefault:"2048"`
	KeyFile         string                 `env:"KEY_FILE"`
	KeyOps          jwk.KeyOperationList   `env:"KEY_OPS"`
	FlattenAudience bool                   `env:"FLATTEN_AUDIENCE"`
}

type Server struct {
	Addr           net.IP        `env:"ADDR,notEmpty"    envDefault:"0.0.0.0"`
	Port           uint16        `env:"PORT,notEmpty"    envDefault:"8080"`
	HTTPReqTimeout time.Duration `env:"HTTP_REQ_TIMEOUT" envDefault:"30s"`
}

type Config struct {
	Server Server `envPrefix:"SERVER_"`
	JWK    JWK    `envPrefix:"JWK_"`
}

func parseSignatureAlgorithm(v string) (any, error) {
	alg, ok := jwa.LookupSignatureAlgorithm(v)
	if !ok {
		return nil, fmt.Errorf("unknown signature algorithm %q", v)
	}

	return alg, nil
}

func New() (*Config, error) {
	cfg, err := env.ParseAsWithOptions[Config](env.Options{
		FuncMap: map[reflect.Type]env.ParserFunc{
			reflect.TypeFor[jwa.SignatureAlgorithm](): parseSignatureAlgorithm,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	return &cfg, nil
}
