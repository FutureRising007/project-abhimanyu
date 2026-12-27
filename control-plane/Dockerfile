# Build context is the repo root (see infra/docker-compose.yml: context: ..)
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY shared/ ./shared/
COPY control-plane/ ./control-plane/
WORKDIR /src/control-plane
RUN CGO_ENABLED=0 go build -trimpath -o /out/control-plane ./cmd/control-plane

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/control-plane /control-plane
# Bake playbooks so non-compose deploys (no bind mount) still have the scoreboard catalog.
# Compose's read-only bind mount over /playbooks still overrides cleanly when present.
COPY playbooks /playbooks
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/control-plane"]
