package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/config"
)

// NO_COLOR cases follow https://no-color.org. config.New covers env parsing.
func TestColorDisabled(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		environ []string
		want    bool
	}{
		{"keeps color if NO_COLOR is unset", nil, false},
		{"keeps color if NO_COLOR is empty", []string{"NO_COLOR="}, false},
		{"disables color if NO_COLOR is 0", []string{"NO_COLOR=0"}, true},
		{"keeps color on a color terminal", []string{"TERM=xterm-256color"}, false},
		{"disables color on a dumb terminal", []string{"TERM=dumb"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.New(tt.environ)
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.Log.ColorDisabled())
		})
	}
}
