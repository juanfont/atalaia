VERSION ?= dev
GO_LDFLAGS = -X github.com/juanfont/atalaia.Version=$(VERSION)

# Pinned detector versions. Bump deliberately; do not float.
# Verify upstream release notes before changing.
TRUFFLEHOG_VERSION ?= 3.90.1
KINGFISHER_VERSION ?= 2.22.0
# SHA-256 of the v$(KINGFISHER_VERSION) release archives, from the
# GitHub release asset digests. Update with the version.
KINGFISHER_SHA256_linux-x64   = a2cbdddbff5d5e779ede609af477ddc517632f7cbc8dd9269b4bb4475f60e0f0
KINGFISHER_SHA256_linux-arm64 = a1f9fc8adeac15dfda9925f92335eba1844a74b7cf4200c07c4d758fd1284d66

PREFIX ?= /usr/local

.PHONY: build test test-integration smoke smoke-corpus smoke-corpus-deep smoke-corpus-discovery vet fmt tidy install-detectors install-trufflehog install-kingfisher clean

build:
	go build -ldflags '$(GO_LDFLAGS)' -o atalaia ./cmd/atalaia

test:
	go test ./...

# Mirror the CI integration job locally. Subprocess detector tests
# t.Skip when the binary isn't on PATH, so this target checks first
# and points at `make install-trufflehog` if it's missing.
test-integration:
	@command -v trufflehog >/dev/null || { \
	    echo "trufflehog not on PATH. run: make install-trufflehog"; \
	    exit 1; \
	}
	go test -count=1 -timeout 180s ./internal/detector ./internal/api ./internal/sweeps

# End-to-end smoke against a real LLM. Override CONFIG to point at
# your own config file. Defaults to internal-docs/smoke.yaml.
smoke:
	CONFIG=$(CONFIG) ./scripts/smoke.sh

# Full integration corpus against a real LLM. Builds atalaia,
# spins it up, runs every fixture under internal/integration/testdata
# and grades overall agreement. Override INTEGRATION_MIN_AGREEMENT
# to tune the pass threshold (default 0.75).
smoke-corpus:
	CONFIG=$(CONFIG) ./scripts/smoke-corpus.sh

# Deep corpus: scan every fixture INTEGRATION_REPEAT times and gate on
# per-fixture agreement, surfacing the model's residual non-determinism
# (the kind that leaks the odd false positive) instead of sampling once.
# Slower; for nightly / pre-release, not every commit.
smoke-corpus-deep:
	INTEGRATION_REPEAT=$(or $(INTEGRATION_REPEAT),20) CONFIG=$(CONFIG) ./scripts/smoke-corpus.sh

# Discovery corpus: the deep-scan fixtures only. Requires
# llm.deep_scan.enabled in the config. Named "discovery", not "deep",
# because smoke-corpus-deep above already means the repeat-N
# non-determinism run and has nothing to do with deep scan.
smoke-corpus-discovery:
	INTEGRATION_ONLY=deep_ CONFIG=$(CONFIG) ./scripts/smoke-corpus.sh

vet:
	go vet ./...

fmt:
	gofmt -l .

tidy:
	go mod tidy

install-detectors: install-trufflehog install-kingfisher

# Trufflehog is AGPL-3.0; it is installed as a binary and invoked as a
# subprocess. Atalaia must never import trufflehog as a Go module.
install-trufflehog:
	curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
		| sh -s -- -b $(PREFIX)/bin v$(TRUFFLEHOG_VERSION)

# Kingfisher ships per-target archives from its GitHub releases. Its
# install script moved, so fetch the pinned archive and check its digest.
install-kingfisher:
	@set -eu; \
	case "$$(uname -s)-$$(uname -m)" in \
		Linux-x86_64) kf=linux-x64 ;; \
		Linux-aarch64|Linux-arm64) kf=linux-arm64 ;; \
		*) echo "install-kingfisher: unsupported platform $$(uname -s)-$$(uname -m)"; exit 1 ;; \
	esac; \
	case "$$kf" in \
		linux-x64) sum=$(KINGFISHER_SHA256_linux-x64) ;; \
		linux-arm64) sum=$(KINGFISHER_SHA256_linux-arm64) ;; \
	esac; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	curl -sSfL -o "$$tmp/kf.tgz" \
		"https://github.com/mongodb/kingfisher/releases/download/v$(KINGFISHER_VERSION)/kingfisher-$$kf.tgz"; \
	echo "$$sum  $$tmp/kf.tgz" | sha256sum -c --quiet; \
	tar -xzf "$$tmp/kf.tgz" -C "$$tmp" kingfisher; \
	install -d $(PREFIX)/bin; \
	install -m 0755 "$$tmp/kingfisher" $(PREFIX)/bin/kingfisher

clean:
	rm -f atalaia
