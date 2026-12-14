# syntax=docker/dockerfile:1

# Build natively.
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS base

WORKDIR /app

COPY go.mod go.sum ./

RUN go mod download


FROM base AS test-unit

COPY internal/ ./internal

RUN mkdir ./coverage

CMD ["go", "test", "-v", "-race", "-covermode=atomic", "-coverprofile=./coverage/coverage.out", "./..."]


FROM base AS test-e2e

COPY e2e ./e2e

CMD ["go", "test", "-v", "--tags", "e2e", "./..."]


FROM base AS build

ARG TARGETOS TARGETARCH

# Cross-compile for the target; -s implies -w.
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOFLAGS="-trimpath -ldflags=-s"

COPY cmd/ ./cmd
COPY internal/ ./internal

RUN go build -o ./tmp/ ./cmd/...


FROM gcr.io/distroless/static-debian13:nonroot AS app

COPY --from=build /app/tmp/local-jwks-server /usr/bin/local-jwks-server
COPY --from=build /app/tmp/local-jwks-server-healthcheck /usr/bin/health

EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=10s --retries=10 CMD [ "/usr/bin/health" ]

ENTRYPOINT ["/usr/bin/local-jwks-server"]
