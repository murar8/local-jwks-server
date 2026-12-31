# local-jwks-server

[![Release](https://github.com/murar8/local-jwks-server/actions/workflows/release.yml/badge.svg)](https://github.com/murar8/local-jwks-server/actions/workflows/release.yml)
[![codecov](https://codecov.io/gh/murar8/local-jwks-server/branch/main/graph/badge.svg?token=XOZ7PWGGLB)](https://codecov.io/gh/murar8/local-jwks-server)

This project provides a local server that can be used to serve a JSON Web Key Set endpoint for testing purposes. It can be used to test applications that rely on a JWKS endpoint for authentication, for example for mocking the auth0 signature verification.

## Running the server

The server can be run using docker:

```bash
docker run --rm -d -p 8080:8080 ghcr.io/murar8/local-jwks-server:latest
```

Docker compose can also be used:

```yaml
services:
    local-jwks-server:
        image: ghcr.io/murar8/local-jwks-server:latest
        volumes:
            # [OPTIONAL] Must contain a private key in PEM format.
            # If no private key file is provided the server will generate
            # a random key upon startup based on the provided configuration.
            # The server configuration must match the private key format.
            # The container runs as uid 65532 by default.
            - ./jwks-private-key.pem:/etc/local-jwks-server/key.pem
        ports:
            - 8080:8080
        # [OPTIONAL] Healthcheck command is configured by default.
        healthcheck:
            retries: 10

    my-app:
        build: .
        environment:
            JWKS_ENDPOINT: http://local-jwks-server:8080/.well-known/jwks.json
        depends_on:
            local-jwks-server:
                condition: service_healthy
```

## Usage

### Retrieving the JSON Web Key Set

The server exposes a JWKS endpoint at `/.well-known/jwks.json` that can be used to retrieve a JSON Web Key Set.

#### Example: Get a key

```bash
curl http://localhost:8080/.well-known/jwks.json
```

```json
{
    "keys": [
        {
            "alg": "RS256",
            "e": "AQAB",
            "kid": "HKciOfRSmWOWz1ryBFw3aBJWRY909fuFVBoftNTksKM",
            "kty": "RSA",
            "n": "wmV9OpuqD2HpOF3Y_eTNy6CasxcZT4gTn5ZUSFgmiTfEpQKaKJYAkhjMMLZfecsoZlSbU6ichG-0xnj1Qvf8coQ60b4kZYlJQiEZLDw0vGU3vb42J9Tj8nV6LjWpn634IyovYXFR7LUR6BGZZYyeZiqxVqfLxvq4D_5i-wwmvCBWV1xgsR6mQER6ommviNzcBC_rxHQ14BdVonAfgbczHN5e6Cw7-AZrSjE6ALrLxT-N9j-w_BLH0hOVbf30DclWNfsESdS9lPSvp5GgihwSIsnCLX8GB8ZhIyMWsQpSEZ8_UXqF4SK8JLyzs5A6UccJwn9OZFV49VcurhLi-lsxhQ",
            "use": "sig"
        }
    ]
}
```

### Generate a signed JWT for testing

The server exposes a `/jwt/sign` endpoint that can be used to generate a signed JWT for testing purposes. This is useful during development and testing to generate a JWT that can be used to authenticate requests. You must provide the JWT payload as a JSON object in the request body.

#### Example: Generate a token

```bash
curl -X POST -H "Content-Type: application/json" -d '{ "sub": "lnzmrr@gmail.com" }' http://localhost:8080/jwt/sign
```

```json
{
    "jwt": "eyJhbGciOiJSUzI1NiIsImtpZCI6IkhLY2lPZlJTbVdPV3oxcnlCRnczYUJKV1JZOTA5ZnVGVkJvZnROVGtzS00iLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJsbnptcnJAZ21haWwuY29tIn0.AgbIIoq9tM1HiLz4DTYbXceqJCLfxRjtwqxkmYM-RdAprL15BcHXwJOxXGHENSrASJ_JmFH2_mXajK_WVITNzuY3K2kbMJNAyL-L20uhggIjZlyBLXGjnM1K48nEK24LZj-_ru0tB3R5xxWM44Go_mbnQKNZfBkYVDgIn7BwD3ld0sf5-aBNBB9cnTbbY67nRiHuDSmYNIJeqUx22YEayMTW3YT756vcWHTJDnaVt1WEwg2ptZrJy7gaIle8e9eKeU1t69GC9vFGkIe7se2iAU-d9xjZx8HG6gExsFR3cFTj63htMkrdqjTPVD1cur6aQ1ZjI2sunjqGdIh8-DlMWQ"
}
```

## Configuration

All configuration is managed via environment variables:

| Name                    | Description                                              | Default                        |
| ----------------------- | -------------------------------------------------------- | ------------------------------ |
| JWK_ALG                 | RFC7518 JWS Algorithm.                                   | RS256                          |
| JWK_KEY_FILE            | Private key file path. Must exist if set.                | /etc/local-jwks-server/key.pem |
| JWK_RSA_KEY_SIZE        | RSA key size.                                            | 2048                           |
| JWK_KEY_OPS             | RFC7517 Key Operations, comma separated. Replaces `use`. | -                              |
| JWK_FLATTEN_AUDIENCE    | Flatten audience to string if single value.              | false                          |
| SERVER_ADDR             | Server listening address.                                | 0.0.0.0                        |
| SERVER_PORT             | Server listening port.                                   | 8080                           |
| SERVER_HTTP_REQ_TIMEOUT | Server HTTP request timeout.                             | 5s                             |
| SERVER_SHUTDOWN_TIMEOUT | Server graceful shutdown timeout.                        | 8s                             |
| NO_COLOR                | Disable colored logs if set to any non-empty value.      | -                              |
| TERM                    | Disable colored logs if set to `dumb`.                   | -                              |

## Contributing

Optionally, `nix develop` (or `direnv allow`) provides all required tooling.

### Installing the git hooks

```bash
prek install
```

### Starting a development server

```bash
go run github.com/air-verse/air@latest
```

### Running the unit test suite

#### With docker

```bash
docker compose -f docker-compose.test.yml run --rm --build test-unit
```

#### Locally

```bash
go test ./...
```

### Running the e2e test suite

```bash
docker compose -f docker-compose.test.yml run --rm --build test-e2e
```

## License

MIT License

Copyright (c) 2023 Lorenzo Murarotto <lnzmrr@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
