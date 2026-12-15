package httpapi

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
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

		// Read fully before parsing so any oversized body yields 413, regardless of content.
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
			status, msg := unmarshalError(err)
			writeError(w, status, msg)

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

// unmarshalError maps an unmarshal failure to a status and message, unwrapping semantic errors to the jwx cause.
func unmarshalError(err error) (int, string) {
	if se, ok := errors.AsType[*json.SemanticError](err); ok {
		return http.StatusUnprocessableEntity, cmp.Or(se.Err, err).Error()
	}

	// Valid JSON (RFC 8259 §4), but ambiguous claims (RFC 7519 §4).
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return http.StatusUnprocessableEntity, err.Error()
	}

	return http.StatusBadRequest, err.Error()
}
