.PHONY: all build test vet clean rpm rpmtest srpm

VERSION?=$(shell cat VERSION)
BIN_DIR=bin
LDFLAGS=-w -s -X redborder-scanner/internal/version.Version=$(VERSION)

all: build

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/rb-scanner ./cmd/rb-scanner

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -rf $(BIN_DIR)
	$(MAKE) -C packaging/rpm clean

rpm:
	$(MAKE) -C packaging/rpm

rpmtest:
	$(MAKE) LATEST=`git stash create` -C packaging/rpm

srpm:
	$(MAKE) -C packaging/rpm srpm
