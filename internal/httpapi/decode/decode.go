package decode

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
)

// Failure is a request decoding failure with the HTTP status to report.
type Failure struct {
	Status int
	Msg    string
}

// JSON decodes the body of r into v, rejecting non-JSON content types and bodies over the limit set by
// [http.MaxBytesReader].
func JSON(r *http.Request, v any) *Failure {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		return &Failure{http.StatusUnsupportedMediaType, "content type must be application/json"}
	}

	// Read fully before parsing so any oversized body yields 413, regardless of content.
	body, err := io.ReadAll(r.Body)
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return &Failure{http.StatusRequestEntityTooLarge, err.Error()}
	}

	if err != nil {
		return &Failure{http.StatusBadRequest, err.Error()}
	}

	if err = json.Unmarshal(body, v); err != nil {
		return unmarshalError(err)
	}

	return nil
}

// unmarshalError maps an unmarshal failure to a status and message, unwrapping semantic errors to the cause.
func unmarshalError(err error) *Failure {
	if se, ok := errors.AsType[*json.SemanticError](err); ok {
		return &Failure{http.StatusUnprocessableEntity, cmp.Or(se.Err, err).Error()}
	}

	// Valid JSON (RFC 8259 §4), but ambiguous members.
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return &Failure{http.StatusUnprocessableEntity, err.Error()}
	}

	return &Failure{http.StatusBadRequest, err.Error()}
}
