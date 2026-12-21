// This command is compiled and copied to the docker container for a simple,
// dependency free health check.

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/murar8/local-jwks-server/internal/config"
)

// Must stay below the Dockerfile HEALTHCHECK --timeout.
const timeout = 5 * time.Second

var errUnexpectedStatus = errors.New("unexpected status")

func run(ctx context.Context) error {
	cfg, err := config.New(os.Environ())
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	url := "http://" + cfg.Server.HostPort() + "/health"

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

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}
