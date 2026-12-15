package httpapi

import (
	"net/http"
)

func handleJWKS(s Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.KeySet())
	}
}
