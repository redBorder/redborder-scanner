.PHONY: all build test test-race vet lint clean rpm rpmtest srpm

VERSION?=$(shell cat VERSION)
BIN_DIR=bin
LDFLAGS=-w -s -X redborder-scanner/internal/version.Version=$(VERSION)

all: build

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/rb-scanner ./cmd/rb-scanner

test:
	go test -mod=vendor ./...

test-race:
	go test -mod=vendor -race ./...

vet:
	go vet -mod=vendor ./...

lint: vet
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	elif [ -f $$(go env GOPATH)/bin/golangci-lint ]; then \
		$$(go env GOPATH)/bin/golangci-lint run ./...; \
	else \
		echo "golangci-lint is not installed. Run 'go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0'"; \
		exit 1; \
	fi

clean:
	rm -rf $(BIN_DIR)
	$(MAKE) -C packaging/rpm clean

rpm:
	$(MAKE) VERSION=$(VERSION) -C packaging/rpm

rpmtest:
	$(MAKE) VERSION=$(VERSION) LATEST=`git stash create` -C packaging/rpm

srpm:
	$(MAKE) VERSION=$(VERSION) -C packaging/rpm srpm
