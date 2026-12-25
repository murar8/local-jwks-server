package httpapi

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

func newError(status int, err error) *errorResponse {
	return &errorResponse{Error: err.Error(), StatusCode: status}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalEncode(jsontext.NewEncoder(w), v) // headers already sent; nothing to recover
}

func writeError(w http.ResponseWriter, response *errorResponse) {
	writeJSON(w, response.StatusCode, response)
}

// handleStatus always responds with status, e.g. 404 -> "not found".
func handleStatus(status int) http.HandlerFunc {
	msg := strings.ToLower(http.StatusText(status))

	return func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, &errorResponse{StatusCode: status, Error: msg})
	}
}
