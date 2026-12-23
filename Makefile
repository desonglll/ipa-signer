BINARY_NAME := ipa-signer
PKG_MAIN    := ./cmd/ipa-signer
DIST_DIR    := dist
PREFIX      ?= /usr/local/bin

VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "2.0.0")
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
BUILD_DATE  ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

LDFLAGS     := -s -w \
	-X github.com/desonglll/ipa-signer/internal/buildinfo.Version=$(VERSION) \
	-X github.com/desonglll/ipa-signer/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/desonglll/ipa-signer/internal/buildinfo.BuildDate=$(BUILD_DATE)

.PHONY: all build build-universal install test vet fmt clean help

all: build

## build: Compile native binary ./ipa-signer for current architecture
build:
	@echo "==> Building $(BINARY_NAME) ($(VERSION), $(COMMIT))..."
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ./$(BINARY_NAME) $(PKG_MAIN)
	@file ./$(BINARY_NAME)

## build-universal: Cross-compile arm64 + amd64 and combine into macOS Universal binary via lipo
build-universal:
	@mkdir -p $(DIST_DIR)
	@echo "==> Building darwin/arm64..."
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-arm64 $(PKG_MAIN)
	@echo "==> Building darwin/amd64..."
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-amd64 $(PKG_MAIN)
	@echo "==> Combining into macOS Universal binary via lipo..."
	lipo -create -output $(DIST_DIR)/$(BINARY_NAME) $(DIST_DIR)/$(BINARY_NAME)-arm64 $(DIST_DIR)/$(BINARY_NAME)-amd64
	@lipo -info $(DIST_DIR)/$(BINARY_NAME)

## install: Build and install binary into $(PREFIX)/$(BINARY_NAME)
install: build
	@echo "==> Installing $(BINARY_NAME) to $(PREFIX)/$(BINARY_NAME)..."
	install -m 0755 ./$(BINARY_NAME) $(PREFIX)/$(BINARY_NAME)

## test: Run all unit and integration tests
test:
	go test -v -count=1 ./...

## vet: Run Go static analysis checks
vet:
	go vet ./...

## fmt: Format all Go source files
fmt:
	gofmt -s -w .

## clean: Remove build artifacts
clean:
	rm -rf ./$(BINARY_NAME) $(DIST_DIR)

## help: Show available Makefile targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## /  /'
