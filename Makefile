VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v3.0.0)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(DATE)

.PHONY: build build-lite build-linux-all build-all test test-race vet clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o kot ./cmd/kot

build-lite:
	CGO_ENABLED=0 go build -tags lite -trimpath -ldflags="$(LDFLAGS)" -o kot-lite ./cmd/kot

build-linux-all:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-linux-amd64 ./cmd/kot
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags lite -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-linux-amd64-lite ./cmd/kot
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-linux-arm64 ./cmd/kot
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lite -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-linux-arm64-lite ./cmd/kot
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -tags lite -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-linux-armv7-lite ./cmd/kot
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags lite -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-linux-mipsle-lite ./cmd/kot

build-all: build-linux-all
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-windows-amd64.exe ./cmd/kot
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-darwin-amd64 ./cmd/kot
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/kot-darwin-arm64 ./cmd/kot

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

clean:
	rm -rf dist kot kot-lite
