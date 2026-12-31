package config

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

var errUnknownSignatureAlgorithm = errors.New("unknown signature algorithm")

type JWK struct {
	Alg             jwa.SignatureAlgorithm `env:"ALG,notEmpty"     envDefault:"RS256"`
	RSAKeySize      int                    `env:"RSA_KEY_SIZE"     envDefault:"2048"`
	KeyFile         string                 `env:"KEY_FILE"`
	KeyOps          jwk.KeyOperationList   `env:"KEY_OPS"`
	FlattenAudience bool                   `env:"FLATTEN_AUDIENCE"`
}

// Server holds the HTTP server settings. Default timeouts are chosen so
// HTTPReqTimeout < ShutdownTimeout < Docker's default 10s stop timeout.
type Server struct {
	Addr            net.IP        `env:"ADDR,notEmpty"    envDefault:"0.0.0.0"`
	Port            uint16        `env:"PORT,notEmpty"    envDefault:"8080"`
	HTTPReqTimeout  time.Duration `env:"HTTP_REQ_TIMEOUT" envDefault:"5s"`
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"8s"`
}

func (s Server) HostPort() string {
	return net.JoinHostPort(s.Addr.String(), strconv.Itoa(int(s.Port)))
}

// Log holds the request log settings, read from standard unprefixed variables.
type Log struct {
	NoColor string `env:"NO_COLOR"`
	Term    string `env:"TERM"`
}

// ColorDisabled reports whether NO_COLOR is non-empty (even "0", see https://no-color.org) or TERM is "dumb".
func (l Log) ColorDisabled() bool {
	return l.NoColor != "" || l.Term == "dumb"
}

type Config struct {
	Server Server `envPrefix:"SERVER_"`
	JWK    JWK    `envPrefix:"JWK_"`
	Log    Log
}

func parseSignatureAlgorithm(v string) (any, error) {
	alg, ok := jwa.LookupSignatureAlgorithm(v)
	if !ok {
		return nil, fmt.Errorf("%w %q", errUnknownSignatureAlgorithm, v)
	}

	return alg, nil
}

// jwx skips validation when given a KeyOperationList directly.
func parseKeyOperationList(v string) (any, error) {
	items := strings.Split(v, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}

	var ops jwk.KeyOperationList
	if err := ops.Accept(items); err != nil {
		return nil, fmt.Errorf("failed to parse key operations: %w", err)
	}

	return ops, nil
}

func New(environ []string) (*Config, error) {
	cfg, err := env.ParseAsWithOptions[Config](env.Options{
		Environment: env.ToMap(environ),
		FuncMap: map[reflect.Type]env.ParserFunc{
			reflect.TypeFor[jwa.SignatureAlgorithm](): parseSignatureAlgorithm,
			reflect.TypeFor[jwk.KeyOperationList]():   parseKeyOperationList,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	return &cfg, nil
}
