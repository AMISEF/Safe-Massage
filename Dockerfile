# Project: Safe Massage
# Author:  AMISEF
# Company: AMISEF STUDIO
# License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
#
# The Safe Massage messenger server as a container.
#
#   docker build -t safemassage .
#   docker run -p 8080:8080 -v safemassage-data:/data \
#     -e SAFEMASSAGE_PUBLIC_ORIGIN=https://chat.example.com safemassage
#
# Every Go dependency is vendored, so the build needs no network access.

FROM golang:1.25-alpine AS build
WORKDIR /src
ENV GOFLAGS=-mod=vendor GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0
COPY . .
ARG VERSION=docker
RUN set -eu; \
    LDFLAGS="-s -w -X github.com/AMISEF/safe-massage/internal/buildinfo.Version=${VERSION}"; \
    mkdir -p webapp/static/wasm; \
    GOOS=js GOARCH=wasm go build -trimpath -ldflags "$LDFLAGS" -o webapp/static/wasm/messenger.wasm ./cmd/messenger-wasm; \
    cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" webapp/static/wasm/; \
    go build -trimpath -ldflags "$LDFLAGS" -o /out/safemassage-server ./cmd/safemassage-server; \
    mkdir -p /out/data

# No shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/safemassage-server /usr/local/bin/safemassage-server
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV SAFEMASSAGE_ADDR=:8080 SAFEMASSAGE_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/safemassage-server"]
