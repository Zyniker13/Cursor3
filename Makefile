.PHONY: build test fmt check

build:
	go build -o fingerprint ./cmd/fingerprint

test:
	go test ./...

fmt:
	gofmt -w .

check: fmt
	test -z "$$(gofmt -l .)"
	go test ./...
