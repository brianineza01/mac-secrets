VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/brianineza/mac-secrets/internal/cli.Version=$(VERSION)

.PHONY: build install test clean ui

build:
	go build -ldflags '$(LDFLAGS)' -o bin/mac-secrets ./cmd/mac-secrets

install:
	go install -ldflags '$(LDFLAGS)' ./cmd/mac-secrets

test:
	go vet ./...
	go test ./...

ui:
	cd ui && npm ci && npm run build

clean:
	rm -rf bin
