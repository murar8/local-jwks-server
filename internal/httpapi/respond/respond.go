package respond

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"strings"
)

type errorResponse struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
}

// JSON writes v as a JSON response with status.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalEncode(jsontext.NewEncoder(w), v) // headers already sent; nothing to recover
}

// Error writes a JSON error response with status and msg.
func Error(w http.ResponseWriter, status int, msg string) {
	JSON(w, status, &errorResponse{Error: msg, StatusCode: status})
}

// Status returns a handler that always responds with status, e.g. 404 -> "not found".
func Status(status int) http.HandlerFunc {
	msg := strings.ToLower(http.StatusText(status))

	return func(w http.ResponseWriter, _ *http.Request) {
		Error(w, status, msg)
	}
}
