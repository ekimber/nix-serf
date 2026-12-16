package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nix-serf/internal/accesslog"
	"nix-serf/internal/server"
	"nix-serf/internal/signing"
	"nix-serf/internal/store"
)

var version = "0.1.0"

func main() {
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("nix-serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Serve a Nix store as a binary cache over HTTP.\n\nOptions:\n")
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nEnvironment:\n")
		fmt.Fprintf(os.Stderr, "  NIX_SECRET_KEY_FILE  Nix secret key used to sign narinfo files\n")
		fmt.Fprintf(os.Stderr, "  NIX_STORE_DIR        Nix store directory (default /nix/store)\n")
		fmt.Fprintf(os.Stderr, "  NIX_REMOTE           Nix store URL, passed through to the nix CLI\n")
	}

	var (
		listen      string
		host        string
		port        int
		accessLog   string
		priority    int
		storeDir    string
		nixBin      string
		showVersion bool
	)
	fs.StringVar(&listen, "listen", "", "address to listen on (default :5000)")
	fs.StringVar(&host, "host", "", "host to listen on when --listen is not set (default all interfaces)")
	fs.IntVar(&port, "port", 5000, "port to listen on when --listen is not set")
	fs.StringVar(&accessLog, "access-log", "", "write access log to this file (e.g. /dev/stderr, or - for stdout)")
	fs.IntVar(&priority, "priority", 30, "binary cache priority advertised in /nix-cache-info")
	fs.StringVar(&storeDir, "store-dir", "", "Nix store directory (default $NIX_STORE_DIR or /nix/store)")
	fs.StringVar(&nixBin, "nix-bin", "nix", "path to the nix executable")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")

	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "nix-serve: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if showVersion {
		fmt.Printf("nix-serve %s\n", version)
		return 0
	}

	if storeDir == "" {
		storeDir = os.Getenv("NIX_STORE_DIR")
	}
	if storeDir == "" {
		storeDir = "/nix/store"
	}
	storeDir = strings.TrimRight(storeDir, "/")
	if storeDir == "" {
		storeDir = "/"
	}

	if listen == "" {
		listen = net.JoinHostPort(host, strconv.Itoa(port))
	}

	var signingKey *signing.Key
	if keyFile, ok := os.LookupEnv("NIX_SECRET_KEY_FILE"); ok {
		key, err := signing.LoadKey(keyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nix-serve: cannot load NIX_SECRET_KEY_FILE %q: %v\n", keyFile, err)
			return 1
		}
		signingKey = key
	}

	accessWriter := os.Stdout
	if accessLog != "" && accessLog != "-" {
		f, err := os.OpenFile(accessLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nix-serve: cannot open access log %q: %v\n", accessLog, err)
			return 1
		}
		defer f.Close()
		accessWriter = f
	}

	logger := log.New(os.Stderr, "", log.LstdFlags)
	st := store.NewCLIStore(storeDir, nixBin)
	srv := server.New(st, storeDir, priority, signingKey, logger)

	var handler http.Handler = srv
	if accessLog != "" {
		handler = accesslog.New(accessWriter).Wrap(handler)
	}

	httpServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	listener, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nix-serve: cannot listen on %s: %v\n", listen, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Printf("nix-serve %s listening on %s (store: %s)", version, listener.Addr(), storeDir)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpServer.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("server error: %v", err)
			return 1
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			_ = httpServer.Close()
		}
	}
	return 0
}
