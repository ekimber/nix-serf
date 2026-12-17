GO ?= go
BIN ?= nix-serve

# This is a pure-Go program. Disable cgo by default so builds and tests work
# without a C compiler (and don't pull in the cgo DNS resolver).
CGO_ENABLED ?= 0
export CGO_ENABLED

.PHONY: build test vet fmt clean

build:
	$(GO) build -o $(BIN) ./cmd/nix-serve

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

clean:
	rm -f $(BIN)
