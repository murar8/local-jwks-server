package token

import (
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

// AllowLegacyRSAKeys lifts the 2048-bit RSA floor jwx v4 enforces on import, process-wide.
// crypto/rsa still rejects keys under 1024 bits.
func AllowLegacyRSAKeys() error {
	if err := jwk.Settings(jwk.WithMinRSAModulusBits(0)); err != nil {
		return fmt.Errorf("failed to relax RSA key size floor: %w", err)
	}

	return nil
}
