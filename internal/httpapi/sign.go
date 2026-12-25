package httpapi

import (
	"net/http"

	"github.com/lestrrat-go/jwx/v4/jwt"
)

type signResponse struct {
	JWT string `json:"jwt"`
}

func handleSign(s Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := jwt.New()
		if res := readJSON(r, t); res != nil {
			writeError(w, res)
			return
		}

		signed, err := s.Sign(t)
		if err != nil {
			writeError(w, newError(http.StatusInternalServerError, err))
			return
		}

		writeJSON(w, http.StatusOK, &signResponse{JWT: string(signed)})
	}
}
