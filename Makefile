.PHONY: build test fmt lint check go-dirs

build:
	CGO_ENABLED=0 go build -o bin/orangebox ./cmd/orangebox
	CGO_ENABLED=0 go build -o bin/orangeboxd ./cmd/orangeboxd

test:
	go test -race ./...

# The directories of the module's packages, which is what go vet, the
# linter and go test read. gofmt on "." would also walk gitignored scratch
# directories such as .superpowers/. Listed once, when make starts.
GO_DIRS := $(shell go list -f '{{.Dir}}' ./...)

# Without a directory gofmt would read standard input and report nothing.
go-dirs:
	@test -n "$(GO_DIRS)" || { echo "go list found no package directories"; exit 1; }

fmt: go-dirs
	gofmt -w $(GO_DIRS)

lint:
	golangci-lint run

check: go-dirs
	@test -z "$$(gofmt -l $(GO_DIRS))" || { echo "gofmt needed on:"; gofmt -l $(GO_DIRS); exit 1; }
	go vet ./...
	$(MAKE) lint
	$(MAKE) test
