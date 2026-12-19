.PHONY: build test fmt lint check

build:
	CGO_ENABLED=0 go build -o bin/orangebox ./cmd/orangebox
	CGO_ENABLED=0 go build -o bin/orangeboxd ./cmd/orangeboxd

test:
	go test -race ./...

fmt:
	gofmt -w .

lint:
	golangci-lint run

check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed on:"; gofmt -l .; exit 1; }
	go vet ./...
	$(MAKE) lint
	$(MAKE) test
