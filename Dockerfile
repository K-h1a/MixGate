FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS go-builder
WORKDIR /src
ARG VERSION=v0.1.0-dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X mixgate/internal/version.Version=${VERSION} -X mixgate/internal/version.Commit=${COMMIT} -X mixgate/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/mixgate-master ./cmd/master

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S mixgate && \
    adduser -S -G mixgate -h /data mixgate && \
    mkdir -p /data && \
    chown -R mixgate:mixgate /data
WORKDIR /data
COPY --from=go-builder /out/mixgate-master /usr/local/bin/mixgate-master
ENV MIXGATE_DATA_DIR=/data \
    MIXGATE_PANEL_HOST=0.0.0.0 \
    MIXGATE_PANEL_PORT=2053 \
    MIXGATE_SUB_HOST=0.0.0.0 \
    MIXGATE_SUB_PORT=2096 \
    MIXGATE_CONTROL_HOST=0.0.0.0 \
    MIXGATE_CONTROL_PORT=2083
USER mixgate
VOLUME ["/data"]
EXPOSE 2053 2096 2083
ENTRYPOINT ["/usr/local/bin/mixgate-master"]
