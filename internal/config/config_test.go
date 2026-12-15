package config_test

import (
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/config"
)

//nolint:paralleltest // Test is not parallelizable due to the use of environment variables.
func TestNew(t *testing.T) {
	t.Run("creates a new config using default values", func(t *testing.T) {
		cfg, err := config.New()
		require.NoError(t, err)
		assert.Equal(t, net.IPv4(0, 0, 0, 0), cfg.Server.Addr)
		assert.Equal(t, uint16(8080), cfg.Server.Port)
		assert.Equal(t, 30*time.Second, cfg.Server.HTTPReqTimeout)
		assert.Equal(t, jwa.RS256(), cfg.JWK.Alg)
		assert.Empty(t, cfg.JWK.KeyFile)
		assert.Empty(t, cfg.JWK.KeyOps)
		assert.Equal(t, 2048, cfg.JWK.RSAKeySize)
		assert.False(t, cfg.JWK.FlattenAudience)
		assert.Equal(t, slog.LevelInfo, cfg.Log.Level)
	})

	t.Run("creates a new config using environment variables", func(t *testing.T) {
		t.Setenv("SERVER_ADDR", "127.0.0.1")
		t.Setenv("SERVER_PORT", "3547")
		t.Setenv("JWK_RSA_KEY_SIZE", "4096")
		t.Setenv("JWK_ALG", "RS512")
		t.Setenv("JWK_KEY_FILE", "/tmp/jwks-private-key")
		t.Setenv("JWK_KEY_OPS", "sign,verify")
		t.Setenv("SERVER_HTTP_REQ_TIMEOUT", "60s")
		t.Setenv("JWK_FLATTEN_AUDIENCE", "true")
		t.Setenv("LOG_LEVEL", "debug")

		cfg, err := config.New()
		require.NoError(t, err)
		assert.Equal(t, net.IPv4(127, 0, 0, 1), cfg.Server.Addr)
		assert.Equal(t, uint16(3547), cfg.Server.Port)
		assert.Equal(t, 60*time.Second, cfg.Server.HTTPReqTimeout)
		assert.Equal(t, jwa.RS512(), cfg.JWK.Alg)
		assert.Equal(t, "/tmp/jwks-private-key", cfg.JWK.KeyFile)
		assert.Equal(t, 4096, cfg.JWK.RSAKeySize)
		assert.Equal(t, jwk.KeyOperationList{"sign", "verify"}, cfg.JWK.KeyOps)
		assert.True(t, cfg.JWK.FlattenAudience)
		assert.Equal(t, slog.LevelDebug, cfg.Log.Level)
	})

	t.Run("returns an error if the log level is unknown", func(t *testing.T) {
		t.Setenv("LOG_LEVEL", "verbose")

		cfg, err := config.New()
		assert.Nil(t, cfg)
		assert.ErrorContains(t, err, `"verbose"`)
	})

	t.Run("returns an error if environment variables are invalid", func(t *testing.T) {
		t.Setenv("SERVER_PORT", "invalid")

		cfg, err := config.New()
		assert.Nil(t, cfg)
		assert.Error(t, err)
	})

	t.Run("returns an error if the port is out of range", func(t *testing.T) {
		t.Setenv("SERVER_PORT", "70000")

		cfg, err := config.New()
		assert.Nil(t, cfg)
		assert.ErrorContains(t, err, "out of range")
	})

	t.Run("trims whitespace around key operations", func(t *testing.T) {
		t.Setenv("JWK_KEY_OPS", " sign , verify ")

		cfg, err := config.New()
		require.NoError(t, err)
		assert.Equal(t, jwk.KeyOperationList{"sign", "verify"}, cfg.JWK.KeyOps)
	})

	t.Run("returns an error if a key operation is unknown", func(t *testing.T) {
		t.Setenv("JWK_KEY_OPS", "sign,bogus")

		cfg, err := config.New()
		assert.Nil(t, cfg)
		assert.ErrorContains(t, err, "invalid keyoperation bogus")
	})

	t.Run("returns an error if the algorithm is unknown", func(t *testing.T) {
		t.Setenv("JWK_ALG", "invalid")

		cfg, err := config.New()
		assert.Nil(t, cfg)
		assert.ErrorContains(t, err, `unknown signature algorithm "invalid"`)
	})
}

func TestServerHostPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		server config.Server
		want   string
	}{
		{"formats an IPv4 address", config.Server{Addr: net.IPv4(127, 0, 0, 1), Port: 8080}, "127.0.0.1:8080"},
		{"brackets an IPv6 address", config.Server{Addr: net.IPv6loopback, Port: 443}, "[::1]:443"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.server.HostPort())
		})
	}
}
