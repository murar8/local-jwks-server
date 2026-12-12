package handler

import (
	"net/http"

	"github.com/go-chi/render"
)

type HandleSignResponse struct {
	Jwt string `json:"jwt"`
}

type ErrorResponse struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
}

func RenderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	render.Status(r, status)
	render.JSON(w, r, &ErrorResponse{Error: msg, StatusCode: status})
}
