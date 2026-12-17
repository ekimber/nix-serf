# nix-serve (Go)

A small Go reimplementation of
[`nix-serve`](https://github.com/edolstra/nix-serve): it serves a Nix store as
a binary cache over HTTP, so other Nix installations can use it as a
substituter.

It implements the same HTTP endpoints and response format:

- `GET /nix-cache-info`
- `GET /<hash>.narinfo`
- `GET /nar/<hash>-<nar-hash>.nar` (with NAR hash verification)
- `GET /nar/<hash>.nar` (legacy URL form)
- `GET /log/<store-path-base-name>`

Unlike the original Perl/PSGI implementation, it has no dependencies outside
the Go standard library and the `nix` CLI. Store queries and NAR/log streaming
are performed by invoking `nix` (`path-info`, `store path-from-hash-part`,
`store dump-path`, and `log`), so local and remote (e.g. daemon/SSH) stores
work the same way as they do with Nix itself.

## Build

This is a pure-Go program, so cgo is not needed. Using the provided
`Makefile` disables cgo automatically, which means no C compiler is required:

```sh
make build
make test
```

The equivalent direct commands are:

```sh
CGO_ENABLED=0 go build -o nix-serve ./cmd/nix-serve
CGO_ENABLED=0 go test ./...
```

`CGO_ENABLED=0` is needed when no C compiler is installed because otherwise
Go's `net` package pulls in the cgo DNS resolver. Alternatively,
`go test -tags netgo ./...` also avoids cgo.

Or with Nix (the flake disables cgo for both the package and the dev shell):

```sh
nix build
nix run . -- --listen 127.0.0.1:5000
nix develop
```

## Project layout

```
cmd/nix-serve/        command entry point
internal/accesslog/   HTTP access logging middleware
internal/narinfo/     .narinfo rendering
internal/nixhash/     Nix base32/base64 and hash parsing
internal/server/      binary cache HTTP handlers
internal/signing/     Nix binary cache key loading and Ed25519 signing
internal/store/       Nix store interface and nix CLI implementation
```

Tests live next to the code they test as Go `_test.go` files.

## Usage

Start a binary cache on port 5000:

```sh
./nix-serve
```

The default listen address is `:5000`. Common options:

```
--listen ADDR       address to listen on (e.g. 127.0.0.1:5000, :5000)
--host HOST         host to use when --listen is not set
--port PORT         port to use when --listen is not set (default 5000)
--priority N        Priority advertised in /nix-cache-info (default 30)
--access-log FILE   write combined access logs (use /dev/stderr or - for stdout)
--store-dir DIR     Nix store directory (default $NIX_STORE_DIR or /nix/store)
--nix-bin PATH      path to the nix executable (default: nix from $PATH)
--log-level LEVEL   log level: debug, info, warn, error (default info)
--log-format FORMAT log format: text or json (default text)
--version           print version
```

### Logging

By default, nix-serve logs structured messages to stderr at `info` level,
including startup configuration (with credentials in `NIX_REMOTE` redacted and
never the secret key material), one line per completed HTTP request (method,
path without query string, status, bytes, duration, remote address), Nix
subprocess failures with duration/exit status/truncated stderr, and
startup/shutdown lifecycle events. Use `--log-level warn` to suppress request
and lifecycle info logs, or `--log-format json` for machine-readable output.

`--access-log` additionally writes traditional combined-format access logs.
New access-log files are created with mode `0600`; on Linux and macOS symlinks
are rejected (except the standard `/dev/stderr` and `/dev/stdout` paths).

Check that it works:

```sh
nix store ping --store http://localhost:5000
```

Then use it as a substituter:

```sh
nix build --substituters http://localhost:5000/ ...
```

The `NIX_REMOTE` environment variable is passed through to the `nix` CLI, so
the server can serve a daemon, local, or remote store.

### Signing

Create a key pair:

```sh
nix-store --generate-binary-cache-key cache.example.org-1 ./secret ./public
```

Run the server with the secret key:

```sh
NIX_SECRET_KEY_FILE=./secret ./nix-serve
```

Signatures are generated as Ed25519 signatures over the standard Nix binary
cache path fingerprint. If a signing key is configured, narinfo files contain
a fresh `Sig:` line for that key; otherwise existing store signatures are
passed through. To verify:

```sh
nix store verify --store http://localhost:5000 \
  --trusted-public-keys "$(cat ./public)" \
  /nix/store/...
```

## Tests

```sh
CGO_ENABLED=0 go test ./...
# equivalent, without needing a C compiler:
go test -tags netgo ./...
# or inside the Nix dev shell / with make installed:
nix develop -c make test
```

The unit tests cover Nix base32 encoding, key parsing/signing, narinfo
rendering, and HTTP endpoint behavior using an in-memory fake store.
