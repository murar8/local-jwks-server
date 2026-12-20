package sign

import (
	"net/http"

	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/murar8/local-jwks-server/internal/httpapi/decode"
	"github.com/murar8/local-jwks-server/internal/httpapi/respond"
)

// Signer signs tokens.
type Signer interface {
	Sign(t jwt.Token) ([]byte, error)
}

type signResponse struct {
	JWT string `json:"jwt"`
}

// Handler returns a handler responding with the request claims signed by s.
// The caller must limit the body size.
func Handler(s Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := jwt.New()
		if failure := decode.JSON(r, t); failure != nil {
			respond.Error(w, failure.Status, failure.Msg)
			return
		}

		signed, err := s.Sign(t)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, err.Error())
			return
		}

		respond.JSON(w, http.StatusOK, &signResponse{JWT: string(signed)})
	}
}
