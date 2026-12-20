# syntax=docker/dockerfile:1
FROM golang:1.26.11-alpine AS builder

ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-s -w -X main.Version=${VERSION}" -o /csar-authn ./cmd/csar-authn

RUN CGO_ENABLED=0 go build -ldflags "-s -w" -o /reconcile-callers ./cmd/reconcile-callers

FROM alpine:3.24.4
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates zlib
RUN adduser -D -u 10001 csar
COPY --from=builder /csar-authn /usr/local/bin/csar-authn
COPY --from=builder /reconcile-callers /usr/local/bin/reconcile-callers
USER csar
ENTRYPOINT ["csar-authn"]
