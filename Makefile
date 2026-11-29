BINARY  := ft-cot-gateway
PKG     := ./cmd/ft-cot-gateway
DIST    := dist
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.Version=$(VERSION)

# Static, no-cgo builds. The serial library (go.bug.st/serial) is pure Go.
GOBUILD = CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all build clean test vet arm64 armv7 amd64 dist run tidy

all: dist

build:
	$(GOBUILD) -o $(BINARY) $(PKG)

arm64:
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o $(DIST)/$(BINARY)-linux-arm64 $(PKG)

armv7:
	GOOS=linux GOARCH=arm GOARM=7 $(GOBUILD) -o $(DIST)/$(BINARY)-linux-armv7 $(PKG)

amd64:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o $(DIST)/$(BINARY)-linux-amd64 $(PKG)

dist: arm64 armv7 amd64
	@echo "built $(VERSION) ->"
	@ls -la $(DIST)

test:
	go test ./...

vet:
	go vet ./...

tidy:
	go mod tidy

run: build
	./$(BINARY) --config ./config.yaml

clean:
	rm -rf $(DIST) $(BINARY)
