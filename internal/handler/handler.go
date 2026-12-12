package handler

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/murar8/local-jwks-server/internal/token"
)

type Handler struct {
	tokenService *token.Service
}

func New(tokenService *token.Service) *Handler {
	return &Handler{tokenService}
}

func (h *Handler) HandleJWKS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.tokenService.KeySet())
}

func (h *Handler) HandleSign(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		WriteError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}

		WriteError(w, status, err.Error())

		return
	}

	t := jwt.New()
	if err = json.Unmarshal(body, t); err != nil {
		status := http.StatusUnprocessableEntity
		if _, ok := errors.AsType[*json.SyntaxError](err); ok {
			status = http.StatusBadRequest
		}

		WriteError(w, status, err.Error())

		return
	}

	signed, err := h.tokenService.SignToken(t)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, &HandleSignResponse{Jwt: string(signed)})
}
