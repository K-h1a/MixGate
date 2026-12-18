VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS = -s -w -X mixgate/internal/version.Version=$(VERSION) -X mixgate/internal/version.Commit=$(COMMIT) -X mixgate/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: build-web build-master build-agents build-all test audit release-local clean

build-web:
	cd web && npm install && npm run build

build-master: build-web
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/mixgate-master ./cmd/master

build-agents:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/node_mix ./cmd/node_mix
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/mixel ./cmd/mixel

build-all: build-master build-agents

audit:
	bash scripts/audit.sh

test:
	go test -v ./...

release-local: build-web
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/mixgate-master-linux-amd64 ./cmd/master
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/node_mix-linux-amd64 ./cmd/node_mix
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/mixel-linux-amd64 ./cmd/mixel
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/mixgate-master-linux-arm64 ./cmd/master
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/node_mix-linux-arm64 ./cmd/node_mix
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/mixel-linux-arm64 ./cmd/mixel
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/mixgate-master-linux-armv7 ./cmd/master
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/node_mix-linux-armv7 ./cmd/node_mix
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/mixel-linux-armv7 ./cmd/mixel
	cp scripts/install.sh scripts/mix.sh scripts/node_mix_menu.sh scripts/mixel_menu.sh dist/
	cd dist && sha256sum * > checksums.txt

clean:
	rm -rf bin dist web/dist
