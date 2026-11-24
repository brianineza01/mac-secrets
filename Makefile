VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/brianineza/mac-secrets/internal/cli.Version=$(VERSION)

.PHONY: build install test clean ui e2e-bin e2e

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

# The fake authenticator is exclusive to these test targets.
e2e-bin:
	go build -tags e2e_auth -ldflags '$(LDFLAGS)' -o bin/mac-secrets-e2e ./cmd/mac-secrets

e2e:
	go test -tags e2e -count=1 -v -timeout 20m ./e2e/
