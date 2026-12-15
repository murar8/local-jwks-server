package httpapi

import (
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/httplog/v3"
)

type errorResponse struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	// Marshal before sending the status, so a failure can still be reported as such.
	body, err := json.Marshal(v)
	if err != nil {
		writeInternalError(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// Headers already sent; client disconnects are logged by httplog.
	_, _ = w.Write(append(body, '\n'))
}

// writeError responds with msg and logs it as response_error; error is reserved for server-side failures.
func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	httplog.SetAttrs(r.Context(), slog.String("response_error", msg))
	writeJSON(w, r, status, &errorResponse{Error: msg, StatusCode: status})
}

// writeInternalError logs err and hides it from the client.
func writeInternalError(w http.ResponseWriter, r *http.Request, err error) {
	_ = httplog.SetError(r.Context(), err)
	writeError(w, r, http.StatusInternalServerError, "internal server error")
}

// handleStatus always responds with status, e.g. 404 -> "not found".
func handleStatus(status int) http.HandlerFunc {
	msg := strings.ToLower(http.StatusText(status))

	return func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, status, msg)
	}
}
