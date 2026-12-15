// This command is compiled and copied to the docker container for a simple,
// dependency free health check.

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/murar8/local-jwks-server/internal/config"
)

// Must stay below the Dockerfile HEALTHCHECK --timeout.
const timeout = 5 * time.Second

var errUnexpectedStatus = errors.New("unexpected status")

func check(url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	// Zero Transport ignores HTTP_PROXY.
	client := &http.Client{Transport: &http.Transport{}}

	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}

	_ = res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %d", errUnexpectedStatus, res.StatusCode)
	}

	return nil
}

// newLogger returns a text logger writing to stderr.
func newLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func main() {
	cfg, err := config.New()
	if err != nil {
		// The configured level is unknown at this point, fall back to the default.
		newLogger(slog.LevelInfo).Error("failed to load config", slog.Any("error", err))
		os.Exit(1)
	}

	logger := newLogger(cfg.Log.Level)

	if err = check("http://" + cfg.Server.HostPort() + "/health"); err != nil {
		logger.Error("health check failed", slog.Any("error", err))
		os.Exit(1)
	}
}
