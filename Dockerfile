# Renovate/Dependabot is intentionally not allowed to float these tags. This
# is the Go 1.26.5 multi-architecture manifest resolved on 2026-08-03.
FROM golang:1.26-bookworm@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651 AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends build-essential git && rm -rf /var/lib/apt/lists/*

COPY go.mod go.sum ./

RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=1 GOOS=linux go build -buildvcs=false -ldflags="-s -w -X 'main.Version=${VERSION}' -X 'main.Commit=${COMMIT}' -X 'main.BuildDate=${BUILD_DATE}'" -o ./CLIProxyAPI ./cmd/server/

FROM debian:bookworm@sha256:9344f8b8992482f80cba753f323adeaf17690076c095ccff6cc9536be98185dc

RUN apt-get update && apt-get install -y --no-install-recommends tzdata ca-certificates && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 cliproxy \
    && useradd --system --uid 10001 --gid cliproxy --no-create-home --shell /usr/sbin/nologin cliproxy \
    && mkdir -p /CLIProxyAPI /etc/cli-proxy-api \
    && chown cliproxy:cliproxy /CLIProxyAPI

COPY --from=builder --chown=cliproxy:cliproxy ./app/CLIProxyAPI /CLIProxyAPI/CLIProxyAPI

COPY --chown=cliproxy:cliproxy config.example.yaml /CLIProxyAPI/config.example.yaml

WORKDIR /CLIProxyAPI

EXPOSE 8317

ENV TZ=Asia/Shanghai

RUN cp /usr/share/zoneinfo/${TZ} /etc/localtime && echo "${TZ}" > /etc/timezone

USER 10001:10001

CMD ["./CLIProxyAPI"]
