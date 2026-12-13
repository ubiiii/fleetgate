# syntax=docker/dockerfile:1
# Base images are pinned by digest; update them deliberately (e.g. Dependabot).

FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -buildid=" -o /out/fleetd ./cmd/fleetd

# distroless/static: no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/fleetd /fleetd
USER 65532:65532
EXPOSE 8080 8443
# Key material arrives via environment variables injected from a secrets
# manager (FLEETGATE_CA_CERT_PEM, FLEETGATE_CA_KEY_PEM, FLEETGATE_TOKEN_KEY,
# FLEETGATE_AUDIT_KEY); nothing secret is baked into the image.
ENTRYPOINT ["/fleetd"]
CMD ["serve", "-admin-addr", ":8080", "-device-addr", ":8443", "-store", "postgres", "-data-dir", "/tmp/fleetd"]
