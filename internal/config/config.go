package config

import (
	"fmt"
	"net"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

type JWK struct {
	Alg             jwa.SignatureAlgorithm `env:"ALG,notEmpty"     envDefault:"RS256"`
	RsaKeySize      int                    `env:"RSA_KEY_SIZE"     envDefault:"2048"`
	KeyFile         string                 `env:"KEY_FILE"         envDefault:"/etc/local-jwks-server/key.pem"`
	KeyOps          jwk.KeyOperationList   `env:"KEY_OPS"`
	FlattenAudience bool                   `env:"FLATTEN_AUDIENCE"`
}

type Server struct {
	Addr           net.IP        `env:"ADDR,notEmpty"    envDefault:"0.0.0.0"`
	Port           int           `env:"PORT,notEmpty"    envDefault:"8080"`
	HTTPReqTimeout time.Duration `env:"HTTP_REQ_TIMEOUT" envDefault:"30s"`
}

type Config struct {
	Server Server `envPrefix:"SERVER_"`
	JWK    JWK    `envPrefix:"JWK_"`
}

func New() (*Config, error) {
	cfg, err := env.ParseAs[Config]()
	if err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	return &cfg, nil
}
