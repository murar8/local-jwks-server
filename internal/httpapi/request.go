package httpapi

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
)

var errContentType = errors.New("content type must be application/json")

func readJSON(r *http.Request, v any) *errorResponse {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		return newError(http.StatusUnsupportedMediaType, errContentType)
	}

	// Read fully before parsing so any oversized body yields 413, regardless of content.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return bodyError(err)
	}

	if err = json.Unmarshal(body, v); err != nil {
		return bodyError(err)
	}

	return nil
}

// bodyError maps a read or unmarshal failure to a status and message, unwrapping semantic errors to their cause.
func bodyError(err error) *errorResponse {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return newError(http.StatusRequestEntityTooLarge, err)
	}

	if se, ok := errors.AsType[*json.SemanticError](err); ok {
		return newError(http.StatusUnprocessableEntity, cmp.Or(se.Err, err))
	}

	// Valid JSON (RFC 8259 §4), but ambiguous claims (RFC 7519 §4).
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return newError(http.StatusUnprocessableEntity, err)
	}

	return newError(http.StatusBadRequest, err)
}
