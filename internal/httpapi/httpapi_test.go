package httpapi_test

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// fakeSigner returns canned results and records the token it was asked to sign.
type fakeSigner struct {
	keySet jwk.Set
	signed []byte
	err    error
	got    jwt.Token
}

func (s *fakeSigner) KeySet() jwk.Set {
	return s.keySet
}

func (s *fakeSigner) Sign(t jwt.Token) ([]byte, error) {
	s.got = t

	return s.signed, s.err
}

// fakeLogEntry records the outcome of a request.
type fakeLogEntry struct {
	reqID  string
	status int
	panic  any
}

func (e *fakeLogEntry) Write(status, _ int, _ http.Header, _ time.Duration, _ any) {
	e.status = status
}

func (e *fakeLogEntry) Panic(v any, _ []byte) {
	e.panic = v
}

// fakeLogFormatter records the entry created for each request.
type fakeLogFormatter struct{ entries []*fakeLogEntry }

func (f *fakeLogFormatter) NewLogEntry(r *http.Request) middleware.LogEntry {
	e := &fakeLogEntry{reqID: middleware.GetReqID(r.Context())}
	f.entries = append(f.entries, e)

	return e
}
