package httpapi

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"

	"github.com/lestrrat-go/jwx/v4/jwt"
)

type signResponse struct {
	JWT string `json:"jwt"`
}

func handleSign(s Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
			writeError(w, r, http.StatusUnsupportedMediaType, "content type must be application/json")
			return
		}

		// Read fully before parsing so any oversized body yields 413, regardless of content.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, r, readErrorStatus(err), err.Error())
			return
		}

		t := jwt.New()
		if err = json.Unmarshal(body, t); err != nil {
			status, cause := unmarshalError(err)
			writeError(w, r, status, cause.Error())

			return
		}

		signed, err := s.Sign(t)
		if err != nil {
			writeInternalError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, &signResponse{JWT: string(signed)})
	}
}

// readErrorStatus maps a body read failure to a status.
func readErrorStatus(err error) int {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return http.StatusRequestEntityTooLarge
	}

	if errors.Is(err, os.ErrDeadlineExceeded) {
		return http.StatusRequestTimeout
	}

	return http.StatusBadRequest
}

// unmarshalError maps an unmarshal failure to a status and the error to report,
// unwrapping semantic errors to the jwx cause.
func unmarshalError(err error) (int, error) {
	if se, ok := errors.AsType[*json.SemanticError](err); ok {
		return http.StatusUnprocessableEntity, cmp.Or(se.Err, err) //nolint:wrapcheck // Only picks one.
	}

	// Valid JSON (RFC 8259 §4), but ambiguous claims (RFC 7519 §4).
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return http.StatusUnprocessableEntity, err
	}

	return http.StatusBadRequest, err
}
