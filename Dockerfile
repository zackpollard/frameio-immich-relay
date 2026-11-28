# syntax=docker/dockerfile:1.7

# The Debian 12 libc in this image matches the getent binary copied below.
FROM gcr.io/distroless/base-nossl-debian12:nonroot AS runtime-base

# ---- build ----
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/frameio-relay \
    ./cmd/frameio-relay

# Keep the base image accounts and add a named UID/GID 1000 for Compose secrets.
RUN --mount=type=bind,from=runtime-base,source=/etc,target=/runtime-etc \
    { cat /runtime-etc/passwd; printf 'frameio:x:1000:1000:Frame.io relay:/nonexistent:/sbin/nologin\n'; } > /out/passwd && \
    { cat /runtime-etc/group; printf 'frameio:x:1000:\n'; } > /out/group

# ---- runtime ----
# Docker uses getent for ownership lookup when injecting Compose secrets.
FROM runtime-base
COPY --from=debian:bookworm-slim /usr/bin/getent /usr/bin/getent
COPY --from=build /out/passwd /etc/passwd
COPY --from=build /out/group /etc/group
COPY --from=build /out/frameio-relay /usr/local/bin/frameio-relay

# Data volumes:
#   /data       persistent — tokens.json + relay-state.json (must be writable)
#   /downloads  persistent — downloaded media lives here
VOLUME ["/data", "/downloads"]

# Webhook receiver port. Frame.io posts to the public URL you put behind
# :9000 (Tailscale Funnel, Cloudflare Tunnel, etc).
EXPOSE 9000

ENTRYPOINT ["/usr/local/bin/frameio-relay"]
CMD [ \
  "-tokens=/data/tokens.json", \
  "-state=/data/relay-state.json", \
  "-out=/downloads", \
  "-webhook-addr=:9000", \
  "-poll=300s" \
]
