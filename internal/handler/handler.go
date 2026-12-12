package handler

import (
	"encoding/json"
	"io"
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
	body, err := io.ReadAll(r.Body)
	if err != nil {
		RenderError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	t := jwt.New()
	if err = json.Unmarshal(body, t); err != nil {
		RenderError(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}

	signed, err := h.tokenService.SignToken(t)
	if err != nil {
		RenderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}

	render.Render(w, r, &HandleSignResponse{Jwt: string(signed)})
}
