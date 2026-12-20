package jwks

import (
	"net/http"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/murar8/local-jwks-server/internal/httpapi/respond"
)

// Handler returns a handler responding with set.
func Handler(set jwk.Set) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		respond.JSON(w, http.StatusOK, set)
	}
}
