package httpapi_test

import (
	"fmt"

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

func (f *fakeSigner) KeySet() jwk.Set {
	return f.keySet
}

func (f *fakeSigner) Sign(t jwt.Token) ([]byte, error) {
	f.got = t

	return f.signed, f.err
}

// fakeLogger records the printed lines.
type fakeLogger struct{ lines []string }

func (l *fakeLogger) Print(v ...any) {
	l.lines = append(l.lines, fmt.Sprint(v...))
}
