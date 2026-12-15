package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/lestrrat-go/jwx/v4/jwt"
)

type signResponse struct {
	JWT string `json:"jwt"`
}

func handleSign(s Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
			writeError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			status := http.StatusBadRequest
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				status = http.StatusRequestEntityTooLarge
			}

			writeError(w, status, err.Error())

			return
		}

		t := jwt.New()
		if err = json.Unmarshal(body, t); err != nil {
			status := http.StatusUnprocessableEntity
			if _, ok := errors.AsType[*json.SyntaxError](err); ok {
				status = http.StatusBadRequest
			}

			writeError(w, status, err.Error())

			return
		}

		signed, err := s.Sign(t)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		writeJSON(w, http.StatusOK, &signResponse{JWT: string(signed)})
	}
}
