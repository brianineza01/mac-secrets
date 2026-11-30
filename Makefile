VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/brianineza/mac-secrets/internal/cli.Version=$(VERSION)

# Man page goes next to the installed binary (<prefix>/bin -> <prefix>/share/man),
# where man(1) finds it automatically when <prefix>/bin is on PATH.
BINDIR ?= $(or $(shell go env GOBIN),$(shell go env GOPATH)/bin)
MANDIR ?= $(abspath $(BINDIR)/../share/man/man1)
# Agent skill directories (Claude Code, and the shared ~/.agents location).
SKILL_DIRS ?= $(HOME)/.claude/skills $(HOME)/.agents/skills

.PHONY: build install install-man install-skill uninstall-skill test clean ui e2e-bin e2e

build:
	go build -ldflags '$(LDFLAGS)' -o bin/mac-secrets ./cmd/mac-secrets

install:
	go install -ldflags '$(LDFLAGS)' ./cmd/mac-secrets

install-man:
	install -d '$(MANDIR)'
	install -m 0644 docs/mac-secrets.1 '$(MANDIR)/mac-secrets.1'

# Symlinks, so the installed skill follows this checkout.
install-skill:
	@for d in $(SKILL_DIRS); do \
		mkdir -p "$$d" && ln -sfn '$(CURDIR)/skills/mac-secrets' "$$d/mac-secrets" && echo "$$d/mac-secrets"; \
	done

uninstall-skill:
	@for d in $(SKILL_DIRS); do \
		if [ -L "$$d/mac-secrets" ]; then rm "$$d/mac-secrets" && echo "removed $$d/mac-secrets"; fi; \
	done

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
