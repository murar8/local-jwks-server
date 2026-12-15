package httpapi

import (
	"net/http"
)

func handleJWKS(s Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, r, http.StatusOK, s.KeySet())
	}
}
