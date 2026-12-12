// This command is compiled and copied to the docker container for a simple,
// dependency free health check.

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/murar8/local-jwks-server/internal/config"
)

func check(url string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}

	res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}

	return nil
}

func main() {
	cfg, err := config.New()
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	host := net.JoinHostPort(cfg.Server.Addr.String(), strconv.Itoa(int(cfg.Server.Port)))
	url := fmt.Sprintf("http://%s/health", host)

	if err = check(url, cfg.Server.HTTPReqTimeout); err != nil {
		log.Fatalf("health check failed: %v", err)
	}
}
