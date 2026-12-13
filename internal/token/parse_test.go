package token_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/murar8/local-jwks-server/internal/token"
)

const rsaTestKey = `
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAyvmWyviHclQ+6KG4PpevsVuaYvl6RFaN+OrksLyZjLbAoSG2
q2f6b9rb2pu5hf50XP4zazgSS2yqyWlI5A+w+GyPPQibMc88DFL5COvNYjshQx5l
NvexTodH5PzJ0vuaOtVx2Bynic2ryPpDmDuTH8x1DjWSqb+2xf6JZIoHfR/MXREh
4D3zqmtTolLuTrWCmtbpCJMvJKu0FuZ0VxYK0jXunF+6zJ59rEFmR9mzkJUiGqnE
HcoRImIxaRpm+trVv5XiSEGkuCx4c9/8EFf2mRkbxpnkKFaMcUf4+2KGBCOijTVy
pGu+Any/0HVqGZ8ETSzndDY+7BD1JFpVzHalpQIDAQABAoIBAB1D2u8yjIuPma8T
8MssNrDqkA941fKizNSDauwP5/m8YyNjB4HzkM3DhKh32coiiSeGn+ZJJDDLdF0W
444SXxs/wm/z3OB+dzN1sSINUZm6BHk3bt4mh2IsVNGEyxqy8Sajc3HL69y4Epkn
JaDTkh+8bHIwh5AXAWTPEYM1TZAcyE06rOpOzfhoNNi7KadMgHBpXI/lGa5yjyAB
RVR8S59i1OiVfT3ydvYOFynb3t7k7PnncFCSnYhqGJO1nzXDclMTIXwS6/ts+j+P
NnQ6onqWtYNSW+AWcGe57yCL8ywrigjjKoKDNRSYQnzb5lFDf9rPBEv8ZXViuvx7
haxnyL8CgYEA7VQ/zfrUrK+RDf0ll98kYvIrij2mpxPQfE+bZusJi4NG2JWJWulV
UZWyTRkzlOInBolDhrwTk2CohC7Ro3yv1yEwSXTh16q6UVFAeQZjq4MpeauB9AFH
go9vvJSfDSKMsyomTcTuUaTBaTxgmltqpqmk2xL0RzXyzrKC+ZLPhdMCgYEA2vF0
p4tPScYRRGMaaGGJssy4noCcGxg7gthYmmK1JOfDVmVXvsRU7aKe1UWq3SNI7U2q
lCrLSCBsTkLBFThQrXsrQ/wo5ZfhOzNc2c7lJJ8/nI9i5bJF8iiL5fIetEck3J5T
xY6tOH+rVVsngUP++PynuJCvxjzXxIuXoDX7o6cCgYEAhL/lWJ//KgCiUILS7lpg
jgALnq3RdA8/ROl6cVzy39i0Xh120SVHFfV34GxCT/sX/S32WX0GLh+Y4ycVGC98
ZAcqbUw1r17ODQI33/pU8fDR2D641/WHPF5jD8bKGJzEusrO1h1beMuBbA3bszuD
MmodznSRsutYP4nWfSdDcQUCgYEAqoP8p3Qe90T0M7+/VGYKmR9J9eASNCPmTVxz
fSG9FJYQExxwfxlnT4AkldNhZELTzEV9wVGm6nCeCUGCISWv57ySkKs1qsJj3vh8
qwGwgpooL6WYj24NfbDIa/jqotr5wXzpn2YkUGlWJe8NUGaFkKMteNfuncTLAr75
AwSoC+cCgYB6ZKuW9NYXtol1tb1/nAj850hujRPSTIs/6uFHQ/vMmrJNOo0fW+k9
2iQZm7k887VPDP42fIca7iAQQP+hG0Puzykg+9BTNIZsRxqyvGphlwvxGgAQC1JI
BCOpj0h9NBn/nKBwWrxdtYqI9eyHI06R5SwizTn5i8voXJ3a0AgjaQ==
-----END RSA PRIVATE KEY-----
`

// Parses with crypto/x509 but cannot sign: crypto/rsa rejects keys under 1024 bits.
const rsa512TestKey = `
-----BEGIN RSA PRIVATE KEY-----
MIIBOQIBAAJBAIUclyMikuIXtkFZ1yWjcRt+NaWqGDfn5zbEEw46F/uHqWUWswqs
3J1bnUmc+BjLEM+cioTlPbqMHCajQWw2GxECAwEAAQJAT5UOTzVGd+IRVvTtilUz
NGq6jDcrj5EYTUfg1Kqq1/gZi//2ZZRqE7lg8eoyqg9yP9AbaWRFk5KXqSStI/Ht
+QIhAO8IQYSuXNs8T8XS5b1DW2KGjufYAyJZsfgNPrVR9wEfAiEAjo+GEcxzPKNW
//1kZJTy4wQ2ecCGfH61qY51tzu+bc8CIGJQ9wHn5fGW4QjxMeWi6tefmO/rfX6H
fhgU+pIB4KLpAiBpNYauMAKDp9AXD/w9Nqeh3oQNioY17pVG0voRBihdhQIgSDIi
GzoOZasWOZRJduse3wFeP9wmSAxyyrrluxd3bWM=
-----END RSA PRIVATE KEY-----
`

// Parses with crypto/x509 but jwx only supports two-prime RSA keys.
const rsaMultiPrimeTestKey = `
-----BEGIN PRIVATE KEY-----
MIICmAIBADANBgkqhkiG9w0BAQEFAASCAoIwggJ+AgEBAoGBAK2PKEdEV91H03gz
fV6wqyLhYTr+IgLpN9thc7l/7m/F7O9x7ExIMzx6WUfgvHexU7NdAKcMzwycxF7l
Q2yzzd8WdJn4ksRqSeFT2XH9kfZFTQofM/T31pTWbBVi03/GK8Hl7HQExBl1N43O
Agx5qi9WG7QkGWeqKgN47bg82jIdAgMBAAECgYEAlRIaxGudFEC3D80Z55TSyRjQ
DH1u9RUfltxzK2cIgxR7V4aAMVzqNQ3ZR90KqZnVLt6E3aiWBgfZ3f+/k2qT966s
c9EF8nZTlafDOLhGYppHYosBQyjKyrPCiUY1cFN9DqMBZyxSYmeO2+wZuWAh3UQz
hz1VuzGh2RHgKl5PmAECKz7o3zgmPCVQQ78k7wTjd9nHR+de4j0tkCExKgF6jPHI
9Y+T7NNepgnrfQECKxmpCkJAKFK+tgxfnkxs1SRj0IWFTU0fnIA83v/vMxlgXxfh
VJx0ujgbvJMCKy7Ma6nIf7u+Tvd10T1QvgrK/Yl4A1NBftPCUB5TfWAsf8h0YZwH
7/q3LQECKwwLZn9Wchb04arJLxqccyeTmosx2Oj8j486A0qK0qd0ru4cnISb3dT8
X/UCKyRzklk8LI9OuVJy761O4RAhBICpuB7Cf6LApttTwKoy/eWR5voHv8/on0Aw
gYowgYcCKxuGF6fuLlZ3M8pH36VdvKVNROW4yFIQ6JFwC3H/0HkfMoWyAzC4khiS
YY8CKwErbJvtSjjQbfn9nepoFlkr9G6SsKiUIV301fetOE29XqdBzlLmtQaoSc8C
KwVhI40aKMJ0z/Iqjg6jfC6174PUj2JxRrq+VbgbTr69Q4whFra+KYb0LoM=
-----END PRIVATE KEY-----
`

const ec256TestKey = `
-----BEGIN EC PRIVATE KEY-----
MHgCAQEEIQD8Tk826SwYPfaA82boHo7J1XjbAR0gUKlVIPK8DerpuqAKBggqhkjO
PQMBB6FEA0IABC9LFZZFczclEn+7A1+qAr2o1DFEh+ThyMeJ0tRoENn0LihQ31jE
05Gj5UhWnP+849rSmQLwMTHNCde/abTuMMw=
-----END EC PRIVATE KEY-----
`

const ec256PublicTestKey = `
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEL0sVlkVzNyUSf7sDX6oCvajUMUSH
5OHIx4nS1GgQ2fQuKFDfWMTTkaPlSFac/7zj2tKZAvAxMc0J179ptO4wzA==
-----END PUBLIC KEY-----
`

const ec256ParamsTestBlock = `
-----BEGIN EC PARAMETERS-----
BggqhkjOPQMBBw==
-----END EC PARAMETERS-----
`

const ec384TestKey = `
-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDAUt6oI45rJwucrfMvvtFjR2Lvx5pgsXqtUg96WP8rRnayUxRCf0bFn
PIhFajKNQj+gBwYFK4EEACKhZANiAARdsvB4IXzn42Izx7Dw5Tg7Pnl9efaRXlCv
sPSQVUm88kP9+8pMvVLdjfgBH66yjTZ3975yNdGLP4Q7kPF/52aZqDxhAnE1j1vN
PBJA+B+r+VnZ/+lpcPgUxKSKGhFL7E8=
-----END EC PRIVATE KEY-----
`

const ec512TestKey = `
-----BEGIN EC PRIVATE KEY-----
MIHcAgEBBEIAo1PCfsyiNN5meo9e75U9JAvDMb+m3K8ML4j4XSIAjfL3S3RGBfvA
kY0AhSxJd0nQnT5VgGoFCJB158qKoV3TrHqgBwYFK4EEACOhgYkDgYYABAGooQR0
x71P7pSBa5SO1Xl359sV9fOU4mxW9W7sADvDknYU3xmJ+GUyyd/wyKCOj3SAiT4o
//Wa2YwtVdMVASxmfwChh4vjB2LSQGuwRej1EH2zWV5FLGPwNarq5RYMWu8S3i43
+S0eSNCaEnshNR1w7VuJxFsa4MdlDJblUfJUguoTgA==
-----END EC PRIVATE KEY-----
`

func TestFromPEM(t *testing.T) {
	t.Parallel()

	for _, alg := range rsaAlgs() {
		t.Run(fmt.Sprintf("parses a %s key", alg), func(t *testing.T) {
			t.Parallel()

			ts, err := token.FromPEM(token.Options{Alg: alg}, []byte(rsaTestKey))
			require.NoError(t, err)
			assert.IsType(t, &rsa.PublicKey{}, publicKey(t, ts))
		})
	}

	ecdsas := []struct {
		alg   jwa.SignatureAlgorithm
		curve elliptic.Curve
		raw   string
	}{
		{jwa.ES256(), elliptic.P256(), ec256TestKey},
		{jwa.ES384(), elliptic.P384(), ec384TestKey},
		{jwa.ES512(), elliptic.P521(), ec512TestKey},
	}

	for _, tt := range ecdsas {
		t.Run(fmt.Sprintf("parses a %s key", tt.alg), func(t *testing.T) {
			t.Parallel()

			ts, err := token.FromPEM(token.Options{Alg: tt.alg}, []byte(tt.raw))
			require.NoError(t, err)

			ecdsaKey, ok := publicKey(t, ts).(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.Equal(t, tt.curve, ecdsaKey.Curve)
		})
	}

	t.Run("returns an error for unsupported algorithms", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.HS256()}, []byte(rsaTestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrUnsupportedAlgorithm)
		assert.EqualError(t, err, "unsupported algorithm: HS256")
	})

	t.Run("returns an error for keys jwx does not support", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.RS256()}, []byte(rsaMultiPrimeTestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrUnusableKey)
	})

	t.Run("returns an error for keys too small to sign with", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.RS256()}, []byte(rsa512TestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrUnusableKey)
	})

	t.Run("returns an error for invalid PEM", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.RS256()}, []byte("invalid"))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrInvalidPEM)
	})

	t.Run("returns an error for mislabelled PEM", func(t *testing.T) {
		t.Parallel()

		raw := strings.ReplaceAll(rsaTestKey, "RSA PRIVATE KEY", "PRIVATE KEY")
		ts, err := token.FromPEM(token.Options{Alg: jwa.RS256()}, []byte(raw))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrInvalidPEM)
	})

	t.Run("skips non private key blocks", func(t *testing.T) {
		t.Parallel()

		// As output by `openssl ecparam -genkey`.
		raw := ec256ParamsTestBlock + ec256PublicTestKey + ec256TestKey
		ts, err := token.FromPEM(token.Options{Alg: jwa.ES256()}, []byte(raw))
		require.NoError(t, err)
		assert.IsType(t, &ecdsa.PublicKey{}, publicKey(t, ts))
	})

	t.Run("returns an error for public key PEM", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.ES256()}, []byte(ec256PublicTestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrInvalidPEM)
	})

	t.Run("returns an error for invalid RSA key", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.RS256()}, []byte(ec256TestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrWrongKeyType)
		assert.EqualError(t, err, "wrong key type: expected RSA private key")
	})

	t.Run("returns an error for invalid ECDSA key", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.ES256()}, []byte(rsaTestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrWrongKeyType)
		assert.EqualError(t, err, "wrong key type: expected ECDSA private key")
	})

	t.Run("returns an error for invalid ECDSA curve", func(t *testing.T) {
		t.Parallel()

		ts, err := token.FromPEM(token.Options{Alg: jwa.ES384()}, []byte(ec256TestKey))
		assert.Nil(t, ts)
		require.ErrorIs(t, err, token.ErrWrongKeyType)
		assert.EqualError(t, err, "wrong key type: expected P-384 curve")
	})
}
