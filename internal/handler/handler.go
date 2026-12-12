package handler

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/go-chi/render"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/murar8/local-jwks-server/internal/token"
)

type Handler struct {
	tokenService *token.Service
}

func New(tokenService *token.Service) *Handler {
	return &Handler{tokenService}
}

func (h *Handler) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, h.tokenService.KeySet())
}

func (h *Handler) HandleSign(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		RenderError(w, r, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}

		RenderError(w, r, status, err.Error())

		return
	}

	t := jwt.New()
	if err = json.Unmarshal(body, t); err != nil {
		status := http.StatusUnprocessableEntity
		if _, ok := errors.AsType[*json.SyntaxError](err); ok {
			status = http.StatusBadRequest
		}

		RenderError(w, r, status, err.Error())

		return
	}

	signed, err := h.tokenService.SignToken(t)
	if err != nil {
		RenderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}

	render.JSON(w, r, &HandleSignResponse{Jwt: string(signed)})
}
