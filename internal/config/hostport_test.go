package config_test

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/murar8/local-jwks-server/internal/config"
)

func TestHostPort(t *testing.T) {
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
