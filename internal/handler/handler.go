package handler

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// TokenService signs tokens and publishes the key set that verifies them.
type TokenService interface {
	KeySet() jwk.Set
	SignToken(t jwt.Token) ([]byte, error)
}

type handlers struct {
	tokenService TokenService
}

func (h *handlers) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.tokenService.KeySet())
}

func (h *handlers) handleSign(w http.ResponseWriter, r *http.Request) {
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

	signed, err := h.tokenService.SignToken(t)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, &signResponse{Jwt: string(signed)})
}
